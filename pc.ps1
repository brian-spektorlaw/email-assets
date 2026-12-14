# Zero-PII Classic Outlook PC signature installer.
# Decrypts only the logged-in user's entry client-side from commands.js over HTTPS.
& {
  $ErrorActionPreference = 'Stop'
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch {}

  $HostBaseUrl = 'https://brian-spektorlaw.github.io/email-assets'
  $LogoUrl = 'https://brian-spektorlaw.github.io/email-assets/assets/logo.png'
  $BadgesUrl = 'https://brian-spektorlaw.github.io/email-assets/assets/badges.png'
  $SigName = 'SpektorSignature'
  $FirmName = 'Gregory Spektor & Associates P.C.'
  $AddressLine1 = '5 Dakota Drive, Suite 300'
  $AddressLine2 = 'Lake Success, New York 11042'
  $MainPhoneDisplay = '+1 (800) 318-8888'
  $MainPhoneTel = '+18003188888'
  $WebsiteDisplay = 'www.crashinjury.com'
  $WebsiteUrl = 'https://www.crashinjury.com'
  $Slogan = 'YOUR SERIOUS INJURY ATTORNEYS'
  $FontStack = "'Segoe UI', Calibri, Arial, Helvetica, sans-serif"
  $ColorGold = '#B29868'
  $ColorBlack = '#000000'
  $ColorRed = '#FF3131'
  $BadgesAlt = 'The National Trial Lawyers Top 100 | Motor Vehicle Trial Lawyers Top 25 | American Institute of Trial Lawyers | Certified | Lawyers of Distinction'

  $ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
  $cmdSrc = (Invoke-WebRequest -Uri "$HostBaseUrl/commands.js?t=$ts" -UseBasicParsing -TimeoutSec 20).Content
  $m = [regex]::Match($cmdSrc, 'const\s+ENCRYPTED_ROSTER\s*=\s*(\{[\s\S]*?\});')
  if (-not $m.Success) { throw 'Could not parse encrypted roster from commands.js' }
  $EncryptedRoster = $m.Groups[1].Value | ConvertFrom-Json

  function Get-Sha256Bytes([string]$s) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)) } finally { $sha.Dispose() }
  }

  function Find-EncryptedEmployee([string]$emailAddr) {
    if ([string]::IsNullOrWhiteSpace($emailAddr)) { return $null }
    $lower = $emailAddr.Trim().ToLowerInvariant()
    $keyBytes = Get-Sha256Bytes ("spektor-k:" + $lower)
    $keyHex = (-join ($keyBytes | ForEach-Object { $_.ToString('x2') })).Substring(0, 24)
    $prop = $EncryptedRoster.PSObject.Properties[$keyHex]
    if ($null -eq $prop -or [string]::IsNullOrWhiteSpace([string]$prop.Value)) { return $null }
    $cipher = [Convert]::FromBase64String([string]$prop.Value)
    $plain = New-Object byte[] $cipher.Length
    $pos = 0
    $blockIdx = 0
    while ($pos -lt $cipher.Length) {
      $blk = Get-Sha256Bytes ("spektor-s:" + $blockIdx + ":" + $lower)
      for ($j = 0; $j -lt $blk.Length -and $pos -lt $cipher.Length; $j++) {
        $plain[$pos] = [byte]($cipher[$pos] -bxor $blk[$j])
        $pos++
      }
      $blockIdx++
    }
    try {
      return ([Text.Encoding]::UTF8.GetString($plain) | ConvertFrom-Json)
    } catch {
      return $null
    }
  }

  function Html-Encode([string]$s) {
    if ($null -eq $s) { return '' }
    return [System.Net.WebUtility]::HtmlEncode($s)
  }

  function Build-Html($emp) {
    $nameEsc = Html-Encode ([string]$emp.name)
    $titleUpper = if ($null -ne $emp.title_upper) { ([string]$emp.title_upper).Trim() } else { '' }
    $titleEsc = Html-Encode $titleUpper
    $ext = if ($null -ne $emp.extension) { ([string]$emp.extension).Trim() } else { '' }
    $emailStr = ([string]$emp.email).Trim()
    $emailEsc = Html-Encode $emailStr
    if ($ext) {
      $phoneDisplay = "$MainPhoneDisplay ext. $ext"
      $extDigits = ($ext -replace '[^0-9]', '')
      $phoneHref = "tel:$MainPhoneTel,$extDigits"
    } else {
      $phoneDisplay = $MainPhoneDisplay
      $phoneHref = "tel:$MainPhoneTel"
    }
    $phoneDisplayEsc = Html-Encode $phoneDisplay
    $firmEsc = Html-Encode $FirmName
    $addr1Esc = Html-Encode $AddressLine1
    $addr2Esc = Html-Encode $AddressLine2
    $badgesAltEsc = Html-Encode $BadgesAlt
    $titleBlock = ''
    if ($titleEsc) {
      $titleBlock = "        <tr>`r`n          <td width=`"274`" style=`"font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:normal; color:$ColorBlack; padding:0; max-width:274px;`">$titleEsc</td>`r`n        </tr>`r`n"
    }
    return @"
<!DOCTYPE html>
<html xmlns:o="urn:schemas-microsoft-com:office:office" xmlns:w="urn:schemas-microsoft-com:office:word">
<head>
<meta http-equiv="Content-Type" content="text/html; charset=utf-8">
<style type="text/css">
  body { margin: 0; padding: 0; }
  a { color: $ColorBlack; text-decoration: none; }
</style>
</head>
<body style="margin:0; padding:0;">
<table border="0" cellpadding="0" cellspacing="0" style="border-collapse:collapse; mso-table-lspace:0pt; mso-table-rspace:0pt; font-family:$FontStack;">
  <tr>
    <td valign="middle" align="center" style="padding:0 14px 0 0; vertical-align:middle;">
      <img src="$LogoUrl" alt="$firmEsc" width="124" height="110" border="0" style="width:124px; height:110px; border:0; outline:none; text-decoration:none;">
    </td>
    <td valign="top" style="border-left:1.5pt solid $ColorGold; padding:0 0 0 14px; vertical-align:top; font-family:$FontStack;">
      <table border="0" cellpadding="0" cellspacing="0" width="274" style="border-collapse:collapse; mso-table-lspace:0pt; mso-table-rspace:0pt; width:274px;">
        <tr>
          <td style="font-family:$FontStack; font-size:12.5pt; line-height:15.5pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorGold; padding:0; white-space:nowrap;">$firmEsc</td>
        </tr>
        <tr>
          <td style="font-family:$FontStack; font-size:12.5pt; line-height:15.5pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorBlack; padding:0; white-space:nowrap;">$nameEsc</td>
        </tr>
$titleBlock        <tr>
          <td style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:normal; color:$ColorBlack; padding:8px 0 0 0; white-space:nowrap;">$addr1Esc<br>$addr2Esc</td>
        </tr>
        <tr>
          <td style="padding:8px 0 0 0;">
            <table border="0" cellpadding="0" cellspacing="0" style="border-collapse:collapse; mso-table-lspace:0pt; mso-table-rspace:0pt;">
              <tr>
                <td width="52" style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorGold; padding:0 8px 1px 0; white-space:nowrap;">Phone</td>
                <td style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:normal; color:$ColorBlack; padding:0 0 1px 0; white-space:nowrap;"><a href="$phoneHref" style="color:$ColorBlack; text-decoration:none;"><span style="color:$ColorBlack; text-decoration:none;">$phoneDisplayEsc</span></a></td>
              </tr>
              <tr>
                <td width="52" style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorGold; padding:0 8px 1px 0; white-space:nowrap;">Email</td>
                <td style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:normal; color:$ColorBlack; padding:0 0 1px 0; white-space:nowrap;"><a href="mailto:$emailEsc" style="color:$ColorBlack; text-decoration:none;"><span style="color:$ColorBlack; text-decoration:none;">$emailEsc</span></a></td>
              </tr>
              <tr>
                <td width="52" style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorGold; padding:0 8px 0 0; white-space:nowrap;">Web</td>
                <td style="font-family:$FontStack; font-size:9pt; line-height:12.5pt; mso-line-height-rule:exactly; font-weight:normal; color:$ColorBlack; padding:0; white-space:nowrap;"><a href="$WebsiteUrl" style="color:$ColorBlack; text-decoration:none;"><span style="color:$ColorBlack; text-decoration:none;">$WebsiteDisplay</span></a></td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="font-family:$FontStack; font-size:12pt; line-height:15pt; mso-line-height-rule:exactly; font-weight:bold; color:$ColorRed; padding:8px 0 0 0; white-space:nowrap;">$Slogan</td>
        </tr>
      </table>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="left" style="padding:10px 0 0 0;">
      <a href="$WebsiteUrl" style="text-decoration:none; border:0;"><img src="$BadgesUrl" alt="$badgesAltEsc" width="426" height="90" border="0" style="width:426px; height:90px; border:0; outline:none; text-decoration:none;"></a>
    </td>
  </tr>
</table>
</body>
</html>
"@
  }

  function Build-Txt($emp) {
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add($FirmName)
    $lines.Add([string]$emp.name)
    if ($null -ne $emp.title_upper -and ([string]$emp.title_upper).Trim()) { $lines.Add(([string]$emp.title_upper).Trim()) }
    $lines.Add('')
    $lines.Add($AddressLine1)
    $lines.Add($AddressLine2)
    $lines.Add('')
    $ext = if ($null -ne $emp.extension) { ([string]$emp.extension).Trim() } else { '' }
    $phone = if ($ext) { "$MainPhoneDisplay ext. $ext" } else { $MainPhoneDisplay }
    $lines.Add("Phone:  $phone")
    $lines.Add("Email:  $(([string]$emp.email).Trim())")
    $lines.Add("Web:    $WebsiteDisplay")
    $lines.Add('')
    $lines.Add($Slogan)
    return ($lines -join "`r`n") + "`r`n"
  }

  function Build-Rtf($emp) {
    $txt = Build-Txt $emp
    $escLines = ($txt -split "`r`n") | ForEach-Object { $_.Replace('\', '\\').Replace('{', '\{').Replace('}', '\}') }
    $body = $escLines -join "\par`r`n"
    return "{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fnil\fcharset0 Segoe UI;}}\viewkind4\uc1\pard\f0\fs18 $body\par`r`n}"
  }

  $OutlookAccounts = @()
  $profileKeys = Get-ChildItem 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Profiles\*\9375CFF0413111d3B88A00104B2A6676\*' -ErrorAction SilentlyContinue
  foreach ($k in $profileKeys) {
    $props = Get-ItemProperty $k.PSPath -ErrorAction SilentlyContinue
    if ($null -ne $props -and $null -ne $props.PSObject.Properties['Account Name']) {
      $an = $props.'Account Name'
      if ($an -is [string] -and $an.Contains('@')) {
        $OutlookAccounts += [PSCustomObject]@{ Path = $k.PSPath; Email = $an.Trim() }
      }
    }
  }

  $emp = $null
  if ($env:SPEKTOR_EMAIL) {
    $emp = Find-EncryptedEmployee $env:SPEKTOR_EMAIL
  } else {
    $matchedMap = @{}
    foreach ($acct in $OutlookAccounts) {
      $cand = Find-EncryptedEmployee $acct.Email
      if ($null -ne $cand) {
        $canon = ([string]$cand.email).Trim().ToLowerInvariant()
        if (-not $matchedMap.ContainsKey($canon)) { $matchedMap[$canon] = $cand }
      }
    }
    if ($matchedMap.Count -eq 1) {
      $emp = @($matchedMap.Values)[0]
    } else {
      $entered = Read-Host 'Enter firm email address'
      $emp = Find-EncryptedEmployee $entered
    }
  }

  if ($null -eq $emp) {
    Write-Host 'ERROR: No matching employee found in firm roster. Double-check the email spelling.' -ForegroundColor Red
    return
  }

  if ($env:SPEKTOR_DRY_RUN -eq '1') {
    Write-Output ("DRY_RUN_OK: {0} <{1}> | {2} | ext={3}" -f $emp.name, $emp.email, $emp.title_upper, $emp.extension)
    return
  }

  $SigDir = Join-Path $env:APPDATA 'Microsoft\Signatures'
  New-Item -ItemType Directory -Force -Path $SigDir | Out-Null
  $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $htm = Build-Html $emp
  $txt = Build-Txt $emp
  $rtf = Build-Rtf $emp
  $emailClean = ([string]$emp.email).Trim()

  foreach ($baseName in @($SigName, "$SigName ($emailClean)")) {
    $legacy = Join-Path $SigDir ($baseName + '_files')
    if (Test-Path $legacy) { Remove-Item -Path $legacy -Recurse -Force -ErrorAction SilentlyContinue }
    [System.IO.File]::WriteAllText((Join-Path $SigDir "$baseName.htm"), $htm, $Utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $SigDir "$baseName.txt"), $txt, $Utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $SigDir "$baseName.rtf"), $rtf, [System.Text.Encoding]::ASCII)
  }

  $SetupPath = 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Setup'
  $MailSettingsPath = 'HKCU:\Software\Microsoft\Office\16.0\Common\MailSettings'
  $MailOptionsPath = 'HKCU:\Software\Microsoft\Office\16.0\Outlook\Options\Mail'
  $TrustedZonePath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\github.io\brian-spektorlaw'
  foreach ($rp in @($SetupPath, $MailSettingsPath, $MailOptionsPath, $TrustedZonePath)) {
    if (-not (Test-Path $rp)) { New-Item -Path $rp -Force | Out-Null }
  }
  Set-ItemProperty -Path $SetupPath -Name 'DisableRoamingSignatures' -Value 1 -Type DWord
  Set-ItemProperty -Path $SetupPath -Name 'DisableRoamingSignaturesTemporaryToggle' -Value 1 -Type DWord
  Set-ItemProperty -Path $MailSettingsPath -Name 'NewSignature' -Value $SigName -Type String
  Set-ItemProperty -Path $MailSettingsPath -Name 'ReplySignature' -Value $SigName -Type String
  Set-ItemProperty -Path $MailOptionsPath -Name 'Send Pictures With Document' -Value 0 -Type DWord
  Set-ItemProperty -Path $TrustedZonePath -Name 'https' -Value 2 -Type DWord

  $updatedAccts = 0
  foreach ($acct in $OutlookAccounts) {
    if ($acct.Email.ToLowerInvariant() -eq $emailClean.ToLowerInvariant()) {
      Set-ItemProperty -Path $acct.Path -Name 'New Signature' -Value $SigName -Type String
      Set-ItemProperty -Path $acct.Path -Name 'Reply Signature' -Value $SigName -Type String
      Set-ItemProperty -Path $acct.Path -Name 'Reply-Forward Signature' -Value $SigName -Type String
      $updatedAccts++
    }
  }

  Write-Host ("SUCCESS: Installed SpektorSignature for {0} <{1}> (Updated Outlook account keys: {2}). Close and reopen Classic Outlook!" -f $emp.name, $emailClean, $updatedAccts) -ForegroundColor Green
}
