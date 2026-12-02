<#
.SYNOPSIS
    Creates the Everpure Resilience Service (ERS) account "svc.ers" in vCenter SSO
    and grants it a custom role built from "vmware rules.json".

.DESCRIPTION
    1. Installs PowerCLI (VCF.PowerCLI, or VMware.PowerCLI on older systems) for the
       current user if it is missing, using PSResourceGet (Install-PSResource).
       PSResourceGet is bootstrapped first if absent. No separate SSO module is needed:
       the script calls the vCenter SSO admin API directly.
    2. Prompts for the vCenter URL and checks the TLS certificate it presents. If this
       computer does not trust it, shows the certificate and its root CA and offers to:
       trust the vCenter root CA (added to the current user's trusted roots only, using
       the CA certificates vCenter publishes at https://<vcenter>/certs/download.zip),
       skip certificate validation for this run, or cancel.
       Then prompts for an administrator username and password.
    3. Connects to vCenter (PowerCLI) and signs in to the vCenter SSO admin service
       (SAML token from the vCenter STS, then SOAP calls to the SSO admin API).
    4. Creates or updates the custom role named in "vmware rules.json" with the
       privilege IDs listed in that file.
    5. Creates "svc.ers" as a LOCAL account in the vCenter built-in SSO domain
       (vsphere.local), prompting for its password. The account is never created in,
       or looked up from, an external identity source (Active Directory, LDAP, ADFS).
       The script checks that this vCenter's built-in SSO domain is vsphere.local
       and stops if it is not.
    6. Grants svc.ers that role on the vCenter root folder, propagating to all children.

    The script is safe to re-run: an existing role is topped up with any missing
    privileges, an existing user is left as is, and an existing permission is
    updated to the correct role.

.PARAMETER RulesFile
    Path to the JSON role definition. Defaults to "vmware rules.json" next to this script.

.PARAMETER ServiceAccountName
    SSO user to create. Defaults to "svc.ers".

.PARAMETER SkipCertificateCheck
    Do not validate the vCenter certificate and do not prompt about it. Use only on
    trusted networks. Without this switch the script checks the certificate and, if it
    is not trusted, offers to trust the vCenter root CA, skip validation for this run,
    or cancel.

.EXAMPLE
    .\ers-vcenter-user-add.ps1

.EXAMPLE
    .\ers-vcenter-user-add.ps1 -SkipCertificateCheck

.NOTES
    Requires PowerShell 5.1 or PowerShell 7+, and an account with rights to manage
    roles, permissions and SSO users (for example administrator@vsphere.local).
    The admin account may come from any identity source; the service account is
    always created locally in vsphere.local.
#>
[CmdletBinding()]
param(
    [string]$RulesFile = (Join-Path $PSScriptRoot 'vmware rules.json'),
    [string]$ServiceAccountName = 'svc.ers',
    [switch]$SkipCertificateCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The service account is always a local account in the vCenter built-in SSO domain.
$SsoDomain = 'vsphere.local'

#region Helpers ---------------------------------------------------------------

function Write-Step([string]$Message) { Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message)   { Write-Host "    [OK]   $Message" -ForegroundColor Green }
function Write-Warn2([string]$Message){ Write-Host "    [WARN] $Message" -ForegroundColor Yellow }

function ConvertTo-PlainText([securestring]$Secure) {
    return [System.Net.NetworkCredential]::new('', $Secure).Password
}

function Get-VCenterHostName([string]$Url) {
    $value = $Url.Trim()
    if ([string]::IsNullOrWhiteSpace($value)) { throw 'vCenter URL cannot be empty.' }
    if ($value -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $value = "https://$value" }
    $uri = $null
    if (-not [Uri]::TryCreate($value, [UriKind]::Absolute, [ref]$uri) -or [string]::IsNullOrWhiteSpace($uri.Host)) {
        throw "'$Url' is not a valid vCenter URL or host name."
    }
    return $uri.Host
}

function Install-RequiredModule {
    param(
        [Parameter(Mandatory)][string[]]$Names,   # first available name wins
        [Parameter(Mandatory)][string]$Command    # a command that proves the module works
    )
    if (Get-Command $Command -ErrorAction SilentlyContinue) {
        Write-Ok "$Command is already available."
        return
    }
    foreach ($name in $Names) {
        if (Get-Module -ListAvailable -Name $name) {
            Import-Module $name -ErrorAction Stop | Out-Null
            if (Get-Command $Command -ErrorAction SilentlyContinue) { Write-Ok "Loaded $name."; return }
        }
    }
    foreach ($name in $Names) {
        try {
            Write-Host "    Installing $name from the PowerShell Gallery with PSResourceGet (CurrentUser scope)..."
            Install-PSResource -Name $name -Repository PSGallery -Scope CurrentUser -TrustRepository -AcceptLicense -Quiet -ErrorAction Stop
            Import-Module $name -ErrorAction Stop | Out-Null
            if (Get-Command $Command -ErrorAction SilentlyContinue) { Write-Ok "Installed $name."; return }
        }
        catch {
            Write-Warn2 "Could not install ${name}: $($_.Exception.Message)"
        }
    }
    throw "Unable to install any of: $($Names -join ', '). Install one manually and re-run."
}

function Get-Sha256Fingerprint([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Certificate.RawData))).Replace('-', ':') }
    finally { $sha.Dispose() }
}

function Get-CertificateDnsNames([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $san = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if ($san) { return $san.Format($false) }
    return $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
}

function Write-CertificateDetails([string]$Label, [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    Write-Host "    $Label"
    Write-Host "      Subject : $($Certificate.Subject)"
    Write-Host "      Issuer  : $($Certificate.Issuer)"
    Write-Host "      Valid   : $($Certificate.NotBefore.ToString('yyyy-MM-dd')) to $($Certificate.NotAfter.ToString('yyyy-MM-dd'))"
    Write-Host "      SHA-1   : $($Certificate.Thumbprint)"
    Write-Host "      SHA-256 : $(Get-Sha256Fingerprint $Certificate)"
}

function Get-VCenterCertificateStatus {
    # Opens a TLS connection to vCenter and reports whether this computer trusts the certificate.
    param([Parameter(Mandatory)][string]$HostName, [int]$Port = 443)

    $state = @{ Certificate = $null; Errors = [System.Net.Security.SslPolicyErrors]::None; ChainStatus = @() }
    $validator = {
        param($s, $presentedCert, $presentedChain, $policyErrors)
        if ($presentedCert) {
            $state.Certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($presentedCert)
        }
        $state.Errors = $policyErrors
        if ($presentedChain) {
            $state.ChainStatus = @($presentedChain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() } | Where-Object { $_ })
        }
        return $true   # accept here; we only want to inspect the certificate
    }.GetNewClosure()
    $callback = [System.Net.Security.RemoteCertificateValidationCallback]$validator

    $tcp = [System.Net.Sockets.TcpClient]::new()
    try {
        $pending = $tcp.BeginConnect($HostName, $Port, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(15000)) { throw "timed out after 15 seconds" }
        $tcp.EndConnect($pending)
        $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $callback)
        try { $ssl.AuthenticateAsClient($HostName, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false) }
        finally { $ssl.Dispose() }
    }
    catch {
        throw "Could not open a TLS connection to ${HostName}:$Port to check its certificate: $($_.Exception.Message)"
    }
    finally { $tcp.Close() }

    if (-not $state.Certificate) { throw "$HostName did not present a TLS certificate." }

    $nameMismatch = ($state.Errors -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateNameMismatch) -ne 0
    $chainErrors  = ($state.Errors -band [System.Net.Security.SslPolicyErrors]::RemoteCertificateChainErrors) -ne 0
    $problems = @()
    if ($nameMismatch) { $problems += "The certificate is not issued for '$HostName'." }
    if ($chainErrors) {
        if ($state.ChainStatus.Count -gt 0) { $problems += $state.ChainStatus | Select-Object -Unique }
        else { $problems += 'The certificate chain is not trusted.' }
    }
    return [pscustomobject]@{
        Certificate  = $state.Certificate
        Trusted      = ($state.Errors -eq [System.Net.Security.SslPolicyErrors]::None)
        NameMismatch = $nameMismatch
        Problems     = $problems
    }
}

function Get-VCenterTrustChain {
    # Downloads the CA certificates vCenter publishes at /certs/download.zip and works out which
    # of them issued the certificate vCenter presented. Nothing is trusted by this function.
    param([Parameter(Mandatory)][string]$HostName,
          [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Leaf)

    $work = Join-Path ([IO.Path]::GetTempPath()) ('ers-vc-certs-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        $zip = Join-Path $work 'download.zip'
        $url = "https://$HostName/certs/download.zip"
        if ($PSVersionTable.PSEdition -eq 'Core') {
            Invoke-WebRequest -Uri $url -OutFile $zip -SkipCertificateCheck -UseBasicParsing -ErrorAction Stop
        }
        else {
            # Windows PowerShell 5.1: accept the untrusted certificate for this one download only.
            Initialize-AcceptAnyCertificate
            $previous = [Net.ServicePointManager]::ServerCertificateValidationCallback
            [Net.ServicePointManager]::ServerCertificateValidationCallback = [ErsAcceptAnyCertificate]::Callback
            try { Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -ErrorAction Stop }
            finally { [Net.ServicePointManager]::ServerCertificateValidationCallback = $previous }
        }

        $extract = Join-Path $work 'x'
        Expand-Archive -LiteralPath $zip -DestinationPath $extract -Force
        $files = @(Get-ChildItem -LiteralPath $extract -Recurse -File | Where-Object { $_.Extension -eq '.crt' })
        if ($files.Count -eq 0) {
            $files = @(Get-ChildItem -LiteralPath $extract -Recurse -File | Where-Object { $_.Extension -match '^\.\d+$' })
        }
        $candidates = @{}
        foreach ($file in $files) {
            try {
                $c = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($file.FullName)
                $candidates[$c.Thumbprint] = $c
            }
            catch { }
        }
        if ($candidates.Count -eq 0) { throw "no CA certificates were found in $url" }

        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
        $chain.ChainPolicy.RevocationMode    = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::AllowUnknownCertificateAuthority
        foreach ($c in $candidates.Values) { [void]$chain.ChainPolicy.ExtraStore.Add($c) }
        [void]$chain.Build($Leaf)
        $elements = @($chain.ChainElements | ForEach-Object { $_.Certificate })
        $root = $elements[$elements.Count - 1]
        if ($elements.Count -lt 2 -or $root.Subject -ne $root.Issuer) {
            throw "the vCenter certificate was not issued by any CA certificate published at $url (it may be signed by an enterprise or public CA; get that root CA from your PKI team)"
        }
        return [pscustomobject]@{
            Root          = $root
            Intermediates = @(if ($elements.Count -gt 2) { $elements[1..($elements.Count - 2)] })
        }
    }
    finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}

function Add-CertificateToCurrentUserStore {
    param([Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
          [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.StoreName]$StoreName)
    $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName, [System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser)
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    try {
        $found = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $Certificate.Thumbprint, $false)
        if ($found.Count -eq 0) { $store.Add($Certificate) }
    }
    finally { $store.Close() }
}

#endregion

#region SSO admin API (SOAP over HTTPS, no extra module) -----------------------
# These functions call the vCenter Security Token Service (STS) and SSO admin service
# directly. They make the same calls as the VMware.vSphere.SsoAdmin module, without its
# dependency on PowerCLI's WCF assemblies, so certificate skipping works the same way on
# Windows PowerShell 5.1 and PowerShell 7.

$script:NsWsse = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd'
$script:NsWsu  = 'http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd'
$script:NsWst  = 'http://docs.oasis-open.org/ws-sx/ws-trust/200512'
$script:NsSaml = 'urn:oasis:names:tc:SAML:2.0:assertion'

function Initialize-AcceptAnyCertificate {
    if (-not ('ErsAcceptAnyCertificate' -as [type])) {
        Add-Type -TypeDefinition @'
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class ErsAcceptAnyCertificate {
    private static bool Accept(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) { return true; }
    public static RemoteCertificateValidationCallback Callback { get { return new RemoteCertificateValidationCallback(Accept); } }
}
'@
    }
}

function ConvertTo-XmlText([string]$Value) {
    if ($null -eq $Value) { return '' }
    return [System.Security.SecurityElement]::Escape($Value)
}

function Get-SoapTime([datetime]$Time) {
    return $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-TextExcerpt([string]$Text) {
    if (-not $Text) { return '(empty response)' }
    $flat = ($Text -replace '\s+', ' ').Trim()
    if ($flat.Length -gt 300) { $flat = $flat.Substring(0, 300) + '...' }
    return $flat
}

function Invoke-SoapRequest {
    # Posts a SOAP message and returns the response as an XmlDocument. SOAP faults are thrown
    # as exceptions; the fault's detail element name is kept in Exception.Data['FaultType'].
    param(
        [Parameter(Mandatory)][string]$Uri,
        [Parameter(Mandatory)][string]$Body,
        [Parameter(Mandatory)][string]$SoapAction,
        [switch]$SkipCertificateCheck
    )
    $request = [System.Net.HttpWebRequest][System.Net.WebRequest]::Create($Uri)
    $request.Method      = 'POST'
    $request.ContentType = 'text/xml; charset=utf-8'
    $request.Accept      = 'text/xml'
    $request.UserAgent   = 'ERS-vCenter-User-Add'
    $request.Timeout     = 120000
    $request.Headers.Add('SOAPAction', $SoapAction)
    if ($SkipCertificateCheck) {
        Initialize-AcceptAnyCertificate
        $request.ServerCertificateValidationCallback = [ErsAcceptAnyCertificate]::Callback
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
    $request.ContentLength = $bytes.Length

    $response = $null
    $text = $null
    $status = 0
    try {
        try {
            $stream = $request.GetRequestStream()
            try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
            $response = $request.GetResponse()
        }
        catch {
            $webEx = $_.Exception
            while ($webEx -and -not ($webEx -is [System.Net.WebException])) { $webEx = $webEx.InnerException }
            if ($webEx -and $webEx.Response) { $response = $webEx.Response }
            else { throw "Could not reach ${Uri}: $($_.Exception.GetBaseException().Message)" }
        }
        $status = [int]$response.StatusCode
        $reader = [System.IO.StreamReader]::new($response.GetResponseStream(), [System.Text.Encoding]::UTF8)
        try { $text = $reader.ReadToEnd() } finally { $reader.Close() }
    }
    finally { if ($response) { $response.Close() } }

    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $true
    try { $xml.LoadXml($text) }
    catch { throw "Unexpected response from $Uri (HTTP $status): $(Get-TextExcerpt $text)" }

    $fault = $xml.SelectSingleNode("//*[local-name()='Fault']")
    if ($fault) {
        $faultString = $fault.SelectSingleNode("*[local-name()='faultstring']")
        $faultCode   = $fault.SelectSingleNode("*[local-name()='faultcode']")
        $detail      = $fault.SelectSingleNode("*[local-name()='detail']/*")
        $message   = if ($faultString -and $faultString.InnerText.Trim()) { $faultString.InnerText.Trim() } else { 'SOAP fault' }
        if ($faultCode -and $faultCode.InnerText.Trim()) { $message = "$message ($($faultCode.InnerText.Trim()))" }
        $faultType = if ($detail) { $detail.LocalName } else { '' }
        $err = [System.Exception]::new($(if ($faultType) { "$message [$faultType]" } else { $message }))
        $err.Data['FaultType'] = $faultType
        throw $err
    }
    if ($status -ge 400) { throw "HTTP $status from ${Uri}: $(Get-TextExcerpt $text)" }
    return ,$xml   # comma stops PowerShell unrolling the XmlDocument into its child nodes
}

function New-SsoSession {
    param(
        [Parameter(Mandatory)][string]$HostName,
        [Parameter(Mandatory)][string]$UserName,
        [Parameter(Mandatory)][securestring]$Password,
        [string]$Domain = 'vsphere.local',
        [switch]$SkipCertificateCheck
    )
    # The STS expects user@domain; accept DOMAIN\user as well.
    $stsUser = $UserName
    if ($stsUser -match '^([^\\]+)\\(.+)$') { $stsUser = "$($Matches[2])@$($Matches[1])" }
    $session = [pscustomobject]@{
        HostName             = $HostName
        UserName             = $stsUser
        Password             = $Password
        StsUri               = "https://$HostName/sts/STSService/$Domain"
        AdminUri             = "https://$HostName/sso-adminserver/sdk/$Domain"
        SkipCertificateCheck = [bool]$SkipCertificateCheck
        Token                = $null
        TokenIssued          = [datetime]::MinValue
    }
    Update-SsoToken -Session $session -Force
    return $session
}

function Update-SsoToken {
    # Gets a SAML bearer token from the vCenter STS using the admin username and password.
    param([Parameter(Mandatory)]$Session, [switch]$Force)
    if (-not $Force -and $Session.Token -and ([datetime]::UtcNow - $Session.TokenIssued).TotalSeconds -lt 120) { return }

    $now     = [datetime]::UtcNow
    $created = Get-SoapTime $now
    $plain   = ConvertTo-PlainText $Session.Password
    try {
        $body = @"
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Header>
<wsse:Security xmlns:wsse="$script:NsWsse" xmlns:wsu="$script:NsWsu">
<wsu:Timestamp wsu:Id="_$([guid]::NewGuid().ToString('N'))"><wsu:Created>$created</wsu:Created><wsu:Expires>$(Get-SoapTime $now.AddSeconds(60))</wsu:Expires></wsu:Timestamp>
<wsse:UsernameToken>
<wsse:Username>$(ConvertTo-XmlText $Session.UserName)</wsse:Username>
<wsse:Password>$(ConvertTo-XmlText $plain)</wsse:Password>
</wsse:UsernameToken>
</wsse:Security>
</SOAP-ENV:Header>
<SOAP-ENV:Body>
<wst:RequestSecurityToken xmlns:wst="$script:NsWst" xmlns:wsu="$script:NsWsu">
<wst:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</wst:TokenType>
<wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>
<wst:Lifetime>
<wsu:Created>$created</wsu:Created>
<wsu:Expires>$(Get-SoapTime $now.AddSeconds(300))</wsu:Expires>
</wst:Lifetime>
<wst:Renewing Allow="false" OK="false"/>
<wst:Delegatable>false</wst:Delegatable>
<wst:KeyType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer</wst:KeyType>
<wst:SignatureAlgorithm>http://www.w3.org/2001/04/xmldsig-more#rsa-sha256</wst:SignatureAlgorithm>
</wst:RequestSecurityToken>
</SOAP-ENV:Body>
</SOAP-ENV:Envelope>
"@
    }
    finally { $plain = $null }

    try {
        $response = Invoke-SoapRequest -Uri $Session.StsUri -Body $body `
                        -SoapAction 'http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue' `
                        -SkipCertificateCheck:$Session.SkipCertificateCheck
    }
    catch {
        $msg = $_.Exception.Message
        if ($msg -match 'credential|authenticat|password|FailedAuthentication') {
            throw "vCenter rejected the administrator username or password ($($Session.UserName)). Details: $msg"
        }
        throw "Could not get an SSO token from $($Session.StsUri). If the message mentions time or expiry, check this computer's clock. Details: $msg"
    }
    finally { $body = $null }

    $assertion = $response.SelectSingleNode("//*[local-name()='Assertion' and namespace-uri()='$script:NsSaml']")
    if (-not $assertion) { throw "The vCenter STS did not return a SAML token: $(Get-TextExcerpt $response.OuterXml)" }

    # Copy the token into its own document, carrying over namespace declarations from the
    # response envelope so it stays valid when embedded in later requests. The token is
    # signed with exclusive canonicalization, so extra declarations do not affect it.
    $doc = New-Object System.Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $copy = $doc.ImportNode($assertion, $true)
    [void]$doc.AppendChild($copy)
    $parent = $assertion.ParentNode
    while ($parent -is [System.Xml.XmlElement]) {
        foreach ($attr in @($parent.Attributes)) {
            if (($attr.Prefix -eq 'xmlns' -or $attr.Name -eq 'xmlns') -and -not $copy.HasAttribute($attr.Name)) {
                $nsAttr = $doc.CreateAttribute($attr.Name, 'http://www.w3.org/2000/xmlns/')
                $nsAttr.Value = $attr.Value
                [void]$copy.Attributes.Append($nsAttr)
            }
        }
        $parent = $parent.ParentNode
    }
    $Session.Token       = $doc.OuterXml
    $Session.TokenIssued = $now
}

function Invoke-SsoAdminOperation {
    # Calls one SSO admin service operation and returns its <returnval> element (or $null).
    param(
        [Parameter(Mandatory)]$Session,
        [Parameter(Mandatory)][string]$Operation,
        [Parameter(Mandatory)][string]$Parameters
    )
    Update-SsoToken -Session $Session
    $now  = [datetime]::UtcNow
    $body = @"
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
<soapenv:Header>
<wsse:Security xmlns:wsse="$script:NsWsse" xmlns:wsu="$script:NsWsu">
<wsu:Timestamp wsu:Id="_$([guid]::NewGuid().ToString('N'))"><wsu:Created>$(Get-SoapTime $now)</wsu:Created><wsu:Expires>$(Get-SoapTime $now.AddSeconds(300))</wsu:Expires></wsu:Timestamp>
$($Session.Token)
</wsse:Security>
</soapenv:Header>
<soapenv:Body>
<$Operation xmlns="urn:sso">$Parameters</$Operation>
</soapenv:Body>
</soapenv:Envelope>
"@
    try {
        $response = Invoke-SoapRequest -Uri $Session.AdminUri -Body $body -SoapAction 'urn:sso/version3_5' `
                        -SkipCertificateCheck:$Session.SkipCertificateCheck
    }
    finally { $body = $null }
    $returnval = $response.SelectSingleNode("//*[local-name()='${Operation}Response']/*[local-name()='returnval']")
    return ,$returnval   # comma stops PowerShell unrolling the XmlElement into its child nodes
}

function Get-SsoSystemDomainNames {
    param([Parameter(Mandatory)]$Session)
    $result = Invoke-SsoAdminOperation -Session $Session -Operation 'Get' `
                  -Parameters '<_this type="SsoAdminIdentitySourceManagementService">identitySourceManagementService</_this>'
    if (-not $result) { return @() }
    return @($result.SelectNodes("*[local-name()='system']/*[local-name()='domains']/*[local-name()='name']") |
             ForEach-Object { $_.InnerText.Trim() })
}

function Find-SsoLocalPersonUser {
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Domain)
    $params = '<_this type="SsoAdminPrincipalDiscoveryService">principalDiscoveryService</_this>' +
              "<userId><name>$(ConvertTo-XmlText $Name)</name><domain>$(ConvertTo-XmlText $Domain)</domain></userId>"
    return Invoke-SsoAdminOperation -Session $Session -Operation 'FindPersonUser' -Parameters $params
}

function New-SsoLocalPersonUser {
    param([Parameter(Mandatory)]$Session, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$Password, [string]$Description)
    $params = '<_this type="SsoAdminPrincipalManagementService">principalManagementService</_this>' +
              "<userName>$(ConvertTo-XmlText $Name)</userName>" +
              "<userDetails><description>$(ConvertTo-XmlText $Description)</description></userDetails>" +
              "<password>$(ConvertTo-XmlText $Password)</password>"
    try { return Invoke-SsoAdminOperation -Session $Session -Operation 'CreateLocalPersonUser' -Parameters $params }
    finally { $params = $null }
}

#endregion

#region 1. Prerequisites ------------------------------------------------------

Write-Step 'Checking prerequisites'

if ($PSVersionTable.PSVersion.Major -lt 5 -or
    ($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -lt 1)) {
    throw "PowerShell 5.1 or later is required. Current version: $($PSVersionTable.PSVersion)"
}
Write-Ok "PowerShell $($PSVersionTable.PSVersion)"

if (-not (Test-Path -LiteralPath $RulesFile)) {
    throw "Role definition file not found: $RulesFile"
}
$rules = Get-Content -LiteralPath $RulesFile -Raw | ConvertFrom-Json
$roleName = $rules.roleName
$requiredIds = @($rules.privilegeIds | Sort-Object -Unique)
$conditionalIds = @()
if ($rules.PSObject.Properties.Name -contains 'conditionalPrivilegeIds') {
    $conditionalIds = @($rules.conditionalPrivilegeIds)
}
if ([string]::IsNullOrWhiteSpace($roleName) -or $requiredIds.Count -eq 0) {
    throw "$RulesFile must contain 'roleName' and a non-empty 'privilegeIds' array."
}
Write-Ok "Loaded role '$roleName' with $($requiredIds.Count) privileges from $(Split-Path $RulesFile -Leaf)"

# Windows PowerShell 5.1 needs TLS 1.2 to reach the PowerShell Gallery.
if ($PSVersionTable.PSEdition -ne 'Core') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

Write-Step 'Checking PSResourceGet (Microsoft.PowerShell.PSResourceGet)'
# PSResourceGet ships with PowerShell 7.4+. On older versions (including Windows PowerShell 5.1)
# it is bootstrapped once from the PowerShell Gallery using the built-in PowerShellGet.
if (-not (Get-Command Install-PSResource -ErrorAction SilentlyContinue)) {
    if (Get-Module -ListAvailable -Name Microsoft.PowerShell.PSResourceGet) {
        Import-Module Microsoft.PowerShell.PSResourceGet -ErrorAction Stop
    }
    else {
        Write-Host '    PSResourceGet not found; bootstrapping it from the PowerShell Gallery (one-time)...'
        if ($PSVersionTable.PSEdition -ne 'Core' -and
            -not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue |
                  Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
        }
        Install-Module -Name Microsoft.PowerShell.PSResourceGet -Repository PSGallery -Scope CurrentUser -Force -ErrorAction Stop
        Import-Module Microsoft.PowerShell.PSResourceGet -ErrorAction Stop
    }
}
if (-not (Get-PSResourceRepository -Name PSGallery -ErrorAction SilentlyContinue)) {
    Register-PSResourceRepository -PSGallery -ErrorAction Stop
}
$psrg = Get-Module Microsoft.PowerShell.PSResourceGet
Write-Ok "PSResourceGet $(if ($psrg) { $psrg.Version } else { '(built in)' }) ready"

Write-Step 'Installing / loading VMware PowerShell modules'
# PowerCLI 9+ is published by Broadcom as VCF.PowerCLI; older releases use VMware.PowerCLI.
Install-RequiredModule -Names @('VCF.PowerCLI', 'VMware.PowerCLI') -Command 'Connect-VIServer'


#endregion

#region 2. Prompt for connection details --------------------------------------

Write-Step 'vCenter connection details'
$vcHost    = Get-VCenterHostName (Read-Host 'vCenter URL or FQDN (e.g. https://vcenter.example.com)')

#endregion

#region 2a. vCenter certificate trust -----------------------------------------

if ($SkipCertificateCheck) {
    Write-Warn2 'Certificate validation is turned off for this run (-SkipCertificateCheck).'
}
else {
    Write-Step "Checking the certificate presented by $vcHost"
    $certStatus = Get-VCenterCertificateStatus -HostName $vcHost
    if ($certStatus.Trusted) {
        Write-Ok 'This computer trusts the vCenter certificate'
    }
    else {
        Write-Warn2 'This computer does not trust the vCenter certificate:'
        $certStatus.Problems | ForEach-Object { Write-Host "           - $_" -ForegroundColor Yellow }
        Write-CertificateDetails 'Certificate presented by vCenter' $certStatus.Certificate
        Write-Host "      Names   : $(Get-CertificateDnsNames $certStatus.Certificate)"

        $trustChain = $null
        if ($certStatus.NameMismatch) {
            Write-Warn2 "The certificate is not issued for '$vcHost', so trusting it will not help."
            Write-Host  '           Cancel and re-run using one of the names listed above, or skip validation for this run.'
        }
        else {
            try {
                $trustChain = Get-VCenterTrustChain -HostName $vcHost -Leaf $certStatus.Certificate
                Write-CertificateDetails "Root CA that issued it (from https://$vcHost/certs/download.zip)" $trustChain.Root
                Write-Host '      Before trusting it, check that the SHA-1 thumbprint matches the root shown in the vSphere Client'
                Write-Host '      under Administration > Certificates > Certificate Management > Trusted Root Certificates.'
            }
            catch {
                Write-Warn2 "Could not get the vCenter root CA certificate: $($_.Exception.Message)"
            }
        }

        $decided = $false
        while (-not $decided) {
            $options = @()
            if ($trustChain) {
                $options += [System.Management.Automation.Host.ChoiceDescription]::new('&Trust',
                    'Add the vCenter root CA to the trusted root certificates of your user account, then continue.')
            }
            $options += [System.Management.Automation.Host.ChoiceDescription]::new('&Skip',
                'Do not validate the vCenter certificate for this run only.')
            $options += [System.Management.Automation.Host.ChoiceDescription]::new('&Cancel',
                'Stop now. No changes are made.')
            $pick   = $Host.UI.PromptForChoice('Untrusted vCenter certificate', 'How do you want to continue?',
                          [System.Management.Automation.Host.ChoiceDescription[]]$options, 0)
            $action = $options[$pick].Label.Replace('&', '')

            if ($action -eq 'Trust') {
                try {
                    Add-CertificateToCurrentUserStore -Certificate $trustChain.Root -StoreName Root
                    foreach ($intermediate in $trustChain.Intermediates) {
                        Add-CertificateToCurrentUserStore -Certificate $intermediate -StoreName CertificateAuthority
                    }
                    Write-Ok "Added '$($trustChain.Root.Subject)' to your trusted root certificates (current user)"
                }
                catch {
                    Write-Warn2 "Could not add the root CA to your trusted certificates: $($_.Exception.Message)"
                    $cerPath = Join-Path $HOME "vcenter-root-$($trustChain.Root.Thumbprint).cer"
                    try {
                        [IO.File]::WriteAllBytes($cerPath, $trustChain.Root.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))
                        Write-Host "           Saved the root CA to $cerPath so you can trust it manually and re-run."
                        if ((Test-Path variable:IsMacOS) -and $IsMacOS) {
                            Write-Host "           On macOS: sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain `"$cerPath`""
                        }
                    }
                    catch { }
                    $trustChain = $null
                    continue
                }
                $certStatus = Get-VCenterCertificateStatus -HostName $vcHost
                if ($certStatus.Trusted) {
                    Write-Ok 'The vCenter certificate is now trusted'
                    $decided = $true
                }
                else {
                    Write-Warn2 "The certificate is still not trusted: $($certStatus.Problems -join ' ')"
                    $trustChain = $null
                }
            }
            elseif ($action -eq 'Skip') {
                $SkipCertificateCheck = [switch]$true
                Write-Warn2 'Certificate validation is turned off for this run.'
                $decided = $true
            }
            else {
                Write-Warn2 'Cancelled. No changes were made.'
                return
            }
        }
    }
}

#endregion

#region 2b. Administrator credentials -----------------------------------------

Write-Step 'vCenter administrator credentials'
$adminUser = (Read-Host 'vCenter administrator username (e.g. administrator@vsphere.local)').Trim()
if ([string]::IsNullOrWhiteSpace($adminUser)) { throw 'Username cannot be empty.' }
$adminPass = Read-Host 'vCenter administrator password' -AsSecureString
$adminCred = [pscredential]::new($adminUser, $adminPass)

$principal = "$($SsoDomain.ToUpper())\$ServiceAccountName"

# Session-only PowerCLI settings (nothing is written to the user's PowerCLI profile).
$certAction = if ($SkipCertificateCheck) { 'Ignore' } else { 'Fail' }
Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction $certAction -Confirm:$false | Out-Null
try { Set-PowerCLIConfiguration -Scope Session -ParticipateInCEIP $false -Confirm:$false -ErrorAction Stop | Out-Null } catch { }

#endregion

$viServer   = $null
$ssoSession = $null
try {
    #region 3. Connect ---------------------------------------------------------

    Write-Step "Connecting to $vcHost"
    try {
        $viServer = Connect-VIServer -Server $vcHost -Credential $adminCred -ErrorAction Stop
    }
    catch {
        if ($_.Exception.Message -match 'certificate|SSL|TLS' -and -not $SkipCertificateCheck) {
            throw "Certificate validation failed for $vcHost. Re-run with -SkipCertificateCheck if the certificate is self-signed. Details: $($_.Exception.Message)"
        }
        throw
    }
    Write-Ok "Connected to vCenter $($viServer.Name) (version $($viServer.Version), build $($viServer.Build))"

    try {
        $ssoSession = New-SsoSession -HostName $vcHost -UserName $adminUser -Password $adminPass `
                          -Domain $SsoDomain -SkipCertificateCheck:$SkipCertificateCheck
    }
    catch {
        throw "Could not sign in to the vCenter SSO service as $adminUser. No changes were made. $($_.Exception.Message)"
    }
    Write-Ok 'Signed in to the vCenter SSO admin service'

    # CreateLocalPersonUser always creates the account in the built-in (system) SSO domain.
    # Make sure that domain is vsphere.local so the account and permission line up.
    $systemDomains = @(Get-SsoSystemDomainNames -Session $ssoSession)
    if ($systemDomains.Count -eq 0) {
        throw 'Could not determine the built-in SSO domain of this vCenter. No changes were made.'
    }
    if (-not ($systemDomains -contains $SsoDomain)) {
        throw "This vCenter's built-in SSO domain is '$($systemDomains -join ', ')', not '$SsoDomain'. The service account must be a local $SsoDomain account, so no changes were made."
    }
    Write-Ok "Built-in SSO domain is $SsoDomain; $ServiceAccountName will be created as a local account there"

    #endregion

    #region 4. Validate privileges and create / update the role ----------------

    Write-Step 'Validating privilege IDs against this vCenter'
    $allPrivs = @{}
    Get-VIPrivilege -Server $viServer -PrivilegeItem | ForEach-Object { $allPrivs[$_.Id] = $_ }

    $missing = @($requiredIds | Where-Object { -not $allPrivs.ContainsKey($_) })
    $privIds = @($requiredIds | Where-Object { $allPrivs.ContainsKey($_) })
    foreach ($id in $conditionalIds) {
        if ($allPrivs.ContainsKey($id)) { $privIds += $id; Write-Ok "Optional privilege present and added: $id" }
        else { Write-Host "    [SKIP] Optional privilege not registered on this vCenter: $id" }
    }
    if ($missing.Count -gt 0) {
        Write-Warn2 "$($missing.Count) privilege(s) from the JSON do not exist on this vCenter and will be skipped:"
        $missing | ForEach-Object { Write-Host "           - $_" -ForegroundColor Yellow }
    }
    Write-Ok "$($privIds.Count) privileges will be assigned"
    $privObjects = @($privIds | ForEach-Object { $allPrivs[$_] })

    Write-Step "Creating / updating role '$roleName'"
    $role = Get-VIRole -Server $viServer -Name $roleName -ErrorAction SilentlyContinue
    if (-not $role) {
        $role = New-VIRole -Server $viServer -Name $roleName -Privilege $privObjects
        Write-Ok "Created role '$roleName'"
    }
    else {
        $existing = @($role.PrivilegeList)
        $toAdd = @($privObjects | Where-Object { $existing -notcontains $_.Id })
        if ($toAdd.Count -gt 0) {
            $role = Set-VIRole -Role $role -AddPrivilege $toAdd -Confirm:$false
            Write-Ok "Role already existed; added $($toAdd.Count) missing privilege(s)"
        }
        else {
            Write-Ok 'Role already exists with all required privileges'
        }
    }

    #endregion

    #region 5. Create the SSO user ---------------------------------------------

    Write-Step "Creating local SSO user $ServiceAccountName@$SsoDomain"
    $user = Find-SsoLocalPersonUser -Session $ssoSession -Name $ServiceAccountName -Domain $SsoDomain
    if ($user) {
        Write-Ok "User already exists; leaving its password unchanged"
    }
    else {
        Write-Host '    vCenter default password policy: 8-20 characters with upper, lower, number and special characters.'
        $created = $false
        while (-not $created) {
            $p1 = Read-Host "Enter a password for $ServiceAccountName" -AsSecureString
            $p2 = Read-Host 'Confirm the password' -AsSecureString
            $plain1 = ConvertTo-PlainText $p1
            $plain2 = ConvertTo-PlainText $p2
            try {
                if ([string]::IsNullOrEmpty($plain1)) { Write-Warn2 'Password cannot be empty.'; continue }
                if ($plain1 -cne $plain2)              { Write-Warn2 'Passwords do not match, try again.'; continue }
                try {
                    [void](New-SsoLocalPersonUser -Session $ssoSession -Name $ServiceAccountName -Password $plain1 `
                               -Description 'Everpure Resilience Service account')
                    $created = $true
                }
                catch {
                    $faultType = [string]$_.Exception.Data['FaultType']
                    if ($faultType -match 'PasswordPolicy' -or $_.Exception.Message -match 'password polic') {
                        Write-Warn2 "The password does not meet this vCenter's SSO password policy. Try another one."
                        Write-Host  "           Details: $($_.Exception.Message)"
                        continue
                    }
                    throw "Failed to create $ServiceAccountName. Details: $($_.Exception.Message)"
                }
            }
            finally { $plain1 = $null; $plain2 = $null }
        }
        if (-not (Find-SsoLocalPersonUser -Session $ssoSession -Name $ServiceAccountName -Domain $SsoDomain)) {
            throw "vCenter reported success but $ServiceAccountName@$SsoDomain cannot be found."
        }
        Write-Ok "Created local user $ServiceAccountName@$SsoDomain"
    }

    #endregion

    #region 6. Grant the role on the vCenter root ------------------------------

    Write-Step "Granting '$roleName' to $principal on the vCenter root (propagate to children)"
    $rootFolder = Get-Folder -Server $viServer -NoRecursion
    $perm = Get-VIPermission -Server $viServer -Entity $rootFolder -Principal $principal -ErrorAction SilentlyContinue |
            Where-Object { $_.Entity.Id -eq $rootFolder.Id }
    if (-not $perm) {
        New-VIPermission -Server $viServer -Entity $rootFolder -Principal $principal -Role $role -Propagate:$true | Out-Null
        Write-Ok 'Permission created'
    }
    elseif ($perm.Role -ne $role.Name -or -not $perm.Propagate) {
        Set-VIPermission -Permission $perm -Role $role -Propagate:$true -Confirm:$false | Out-Null
        Write-Ok 'Existing permission updated'
    }
    else {
        Write-Ok 'Permission already in place'
    }

    #endregion

    Write-Step 'Done'
    Write-Host "    Account     : $ServiceAccountName@$SsoDomain (local SSO account)"
    Write-Host "    Role        : $roleName ($($privIds.Count) privileges)"
    Write-Host "    Assigned on : vCenter root folder '$($rootFolder.Name)' (propagating)"
    Write-Host ''
    Write-Warn2 'vSphere Tagging privileges act on tags and categories, which are global objects.'
    Write-Host  '           If ERS must create or delete tags/categories, also add this role as a Global Permission'
    Write-Host  '           in the vSphere Client: Administration > Access Control > Global Permissions.'
}
finally {
    if ($ssoSession) { $ssoSession.Token = $null; $ssoSession.Password = $null }
    if ($viServer)  { Disconnect-VIServer -Server $viServer -Confirm:$false -ErrorAction SilentlyContinue }
    $adminPass = $null; $adminCred = $null
}
