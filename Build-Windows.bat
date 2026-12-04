@echo off
setlocal DisableDelayedExpansion
pushd "%~dp0" || exit /b 1
python scripts\local_build.py %*
set "build_exit=%errorlevel%"
popd
exit /b %build_exit%
