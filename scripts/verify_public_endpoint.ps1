param(
    [Parameter(Mandatory = $true)]
    [uri] $Url,
    [string] $ExpectedKeyPath = (Join-Path $PSScriptRoot '..\site\.well-known\appspecific\com.tesla.3p.public-key.pem')
)

$localHosts = @('localhost', '127.0.0.1', '::1')
if ($Url.Scheme -ne 'https' -and -not ($localHosts -contains $Url.Host)) {
    throw 'Only HTTPS is allowed, except for loopback-only local tests.'
}

$expectedBytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ExpectedKeyPath))
$handler = [System.Net.Http.HttpClientHandler]::new()
$handler.AllowAutoRedirect = $false
$client = [System.Net.Http.HttpClient]::new($handler)
try {
    $response = $client.GetAsync($Url.AbsoluteUri).GetAwaiter().GetResult()
    try {
        if ([int]$response.StatusCode -ge 300 -and [int]$response.StatusCode -lt 400) {
            throw "Redirect is forbidden; received HTTP $([int]$response.StatusCode)."
        }
        if ([int]$response.StatusCode -ne 200) {
            throw "Expected HTTP 200; received HTTP $([int]$response.StatusCode)."
        }
        $actualBytes = $response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if ([Convert]::ToBase64String($expectedBytes) -cne [Convert]::ToBase64String($actualBytes)) {
            throw 'The served response does not match the reviewed public-key file byte-for-byte.'
        }
        $sha256 = [System.Security.Cryptography.SHA256]::Create()
        try {
            $sha = $sha256.ComputeHash($actualBytes)
            $hex = ([BitConverter]::ToString($sha) -replace '-', '').ToLowerInvariant()
        }
        finally {
            $sha256.Dispose()
        }
        $mediaType = $response.Content.Headers.ContentType.MediaType
        if ($mediaType -notin @('text/plain', 'application/x-pem-file', 'application/octet-stream')) {
            throw "Unexpected content type '$mediaType'."
        }
        "PASS: HTTP 200, no redirect, exact public-key bytes, length=$($actualBytes.Length), sha256=$hex, content-type=$mediaType"
    }
    finally {
        $response.Dispose()
    }
}
finally {
    $client.Dispose()
    $handler.Dispose()
}
