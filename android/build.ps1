$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk  = "D:\REA-Lab\android-sdk"
$bt   = "$sdk\build-tools\34.0.0"
$aj   = "$sdk\platforms\android-34\android.jar"
$jdk  = "D:\REA-Lab\jdk\bin"

$build = "$root\build"
$gen   = "$build\gen"
$cls   = "$build\classes"
$dex   = "$build\dex"
$r8    = "$build\r8.jar"

if (-not (Test-Path $r8)) {
    Write-Host "downloading r8 9.6.1 ..."
    Invoke-WebRequest -Uri "https://maven.google.com/com/android/tools/r8/9.6.1/r8-9.6.1.jar" -OutFile $r8 -UseBasicParsing
}

Remove-Item -Recurse -Force $gen, $cls, $dex -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $gen, $cls, $dex | Out-Null

Write-Host "[1/6] aapt2 compile + link"
& "$bt\aapt2.exe" compile --dir "$root\res" -o "$build\res.zip"
& "$bt\aapt2.exe" link -o "$build\app-unsigned.apk" `
    -I $aj `
    --manifest "$root\AndroidManifest.xml" `
    --java $gen `
    --min-sdk-version 23 --target-sdk-version 34 `
    --version-code 3 --version-name "1.0.2" `
    --auto-add-overlay `
    "$build\res.zip"

Write-Host "[2/6] javac"
$sources = Get-ChildItem -Recurse -Path "$root\src","$gen" -Filter *.java | ForEach-Object { $_.FullName }
& "$jdk\javac.exe" -source 8 -target 8 -encoding UTF-8 -nowarn -classpath $aj -d $cls $sources

Write-Host "[3/6] d8"
$classes = Get-ChildItem -Recurse -Path $cls -Filter *.class | ForEach-Object { $_.FullName }
& "$jdk\java.exe" -cp $r8 com.android.tools.r8.D8 --release --min-api 23 --lib $aj --output $dex $classes

Write-Host "[4/6] pack dex into apk"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open("$build\app-unsigned.apk", "Update")
$entry = $zip.GetEntry("classes.dex")
if ($entry) { $entry.Delete() }
[System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, "$dex\classes.dex", "classes.dex", [System.IO.Compression.CompressionLevel]::Optimal) | Out-Null
$zip.Dispose()

Write-Host "[5/6] zipalign"
& "$bt\zipalign.exe" -f -p 4 "$build\app-unsigned.apk" "$build\app-aligned.apk"

Write-Host "[6/6] sign"
$ks = "$root\aimili-release.keystore"
if (-not (Test-Path $ks)) {
    & "$jdk\keytool.exe" -genkeypair -keystore $ks -alias aimili -keyalg RSA -keysize 2048 `
        -validity 10950 -storepass aimilivpn2026 -keypass aimilivpn2026 `
        -dname "CN=AimiliVPN, OU=Android, O=Aimili, L=Yichang, ST=Hubei, C=CN"
}
$out = "$root\AimiliVPN-Public-1.0.2.apk"
if (Test-Path $out) { Remove-Item $out -Force }
& "$bt\apksigner.bat" sign --ks $ks --ks-pass pass:aimilivpn2026 --key-pass pass:aimilivpn2026 `
    --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true `
    --out $out "$build\app-aligned.apk"

& "$bt\apksigner.bat" verify --print-certs $out | Select-Object -First 4
Write-Host "OUTPUT: $out"
Get-Item $out | Select-Object FullName, Length


