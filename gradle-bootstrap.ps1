$ErrorActionPreference = "Stop"
$Version = "9.5.1"
$Base = Join-Path $env:USERPROFILE ".gradle\tester1-bootstrap"
$Dist = Join-Path $Base "gradle-$Version"
$Zip = Join-Path $Base "gradle-$Version-bin.zip"
$Gradle = Join-Path $Dist "bin\gradle.bat"
if (!(Test-Path $Gradle)) {
  New-Item -ItemType Directory -Force -Path $Base | Out-Null
  if (!(Test-Path $Zip)) {
    Invoke-WebRequest -Uri "https://services.gradle.org/distributions/gradle-$Version-bin.zip" -OutFile $Zip
  }
  if (Test-Path $Dist) { Remove-Item -Recurse -Force $Dist }
  Expand-Archive -Path $Zip -DestinationPath $Base -Force
}
& $Gradle @args
exit $LASTEXITCODE
