# Installs what scripts/check-android needs to run its emulators on a Windows host while the checks run in WSL
# (android/README.md): the Windows Hypervisor Platform, the Android emulator with adb, and the two acceptance AVDs.
# Run it once in an elevated PowerShell; a later run only checks. Windows needs a restart when it reports that the
# Hypervisor Platform was just enabled and the acceleration check at the end is not "usable".
param([string]$Sdk = 'C:\Android\Sdk', [string]$AvdHome = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Sdk), 'avd'))
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
# The AVDs of scripts/prepare-android-linux (scripts/check_android_test.py compares the two lists).
$avds = [ordered]@{
  'Elarni_API_30'     = @('system-images;android-30;google_apis;x86_64', '2G')
  'Elarni_API_36_16K' = @('system-images;android-36;google_apis_ps16k;x86_64', '3G')
}
$hardware = [ordered]@{ 'hw.cpu.ncore' = '4'; 'hw.keyboard' = 'no'; 'hw.gpu.enabled' = 'no'; 'disk.dataPartition.size' = '10G' }
New-Item -ItemType Directory -Force $Sdk, $AvdHome | Out-Null
if ((Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform).State -ne 'Enabled') {
  dism /online /enable-feature /featurename:HypervisorPlatform /all /norestart | Select-Object -Last 4
}
$tools = "$Sdk\cmdline-tools\latest\bin"
if (-not (Test-Path "$tools\sdkmanager.bat")) {
  # The address the Android Studio download page gives for the command-line tools.
  $zip = "$env:TEMP\elarni-cmdline-tools.zip"; $unpacked = "$env:TEMP\elarni-cmdline-tools"
  Invoke-WebRequest 'https://dl.google.com/android/repository/commandlinetools-win_latest.zip' -OutFile $zip
  Remove-Item -Recurse -Force $unpacked -ErrorAction SilentlyContinue
  Expand-Archive $zip $unpacked
  New-Item -ItemType Directory -Force "$Sdk\cmdline-tools" | Out-Null
  Move-Item "$unpacked\cmdline-tools" "$Sdk\cmdline-tools\latest"
}
$env:ANDROID_HOME = $Sdk; $env:ANDROID_SDK_ROOT = $Sdk; $env:ANDROID_AVD_HOME = $AvdHome
$ErrorActionPreference = 'Continue'
(1..40 | ForEach-Object { 'y' }) | & "$tools\sdkmanager.bat" --sdk_root=$Sdk --licenses 2>&1 | Select-Object -Last 1
# Through cmd with the package quoted: a batch file's own argument parsing splits a bare package name at its semicolons.
foreach ($package in @('emulator', 'platform-tools') + ($avds.Values | ForEach-Object { $_[0] })) {
  cmd /c "`"$tools\sdkmanager.bat`" --sdk_root=$Sdk `"$package`" 2>&1" | Select-Object -Last 1
}
foreach ($name in $avds.Keys) {
  $image, $ram = $avds[$name]; $config = "$AvdHome\$name.avd\config.ini"
  if (-not ((Test-Path $config) -and ((Get-Content $config -Raw) -match [regex]::Escape($image.Replace(';', '\'))))) {
    cmd /c "echo no| `"$tools\avdmanager.bat`" create avd --force -n $name -k `"$image`" -d medium_phone 2>&1" | Select-Object -Last 1
  }
  $settings = [ordered]@{}
  Get-Content $config | Where-Object { $_ -match '=' } | ForEach-Object { $key, $value = $_ -split '=', 2; $settings[$key] = $value }
  foreach ($key in $hardware.Keys) { $settings[$key] = $hardware[$key] }
  $settings['hw.ramSize'] = $ram
  [IO.File]::WriteAllLines($config, ($settings.GetEnumerator() | ForEach-Object { $_.Key + '=' + $_.Value }))
}
& "$Sdk\emulator\emulator.exe" -list-avds 2>&1
& "$Sdk\emulator\emulator.exe" -accel-check 2>&1 | Select-Object -Last 1
