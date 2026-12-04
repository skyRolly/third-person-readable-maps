@echo off
setlocal
pushd "%~dp0" || exit /b 1
for %%D in ("build\libs" "build\reports\verification") do (
  if exist "%%~D" (
    rmdir /s /q "%%~D"
    if exist "%%~D" (
      echo Failed to invalidate previous build output: %%~D 1>&2
      popd
      exit /b 1
    )
  )
)
python scripts\verify_gradle_wrapper.py || (
  popd
  exit /b 1
)
call gradlew.bat --no-daemon --console=plain clean build %*
set "build_exit=%errorlevel%"
if "%build_exit%"=="0" echo Built Fabric mod in "%~dp0build\libs".
popd
exit /b %build_exit%
