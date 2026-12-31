@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
cl.exe /nologo /O2 /LD /EHsc /MT /W4 /std:c++17 /Fe:"%~dp0DBDScaleformPatcher.asi" "%~dp0DBDScaleformPatcher.cpp" /link /OUT:"%~dp0DBDScaleformPatcher.asi"
if errorlevel 1 exit /b 1
del /q "%~dp0DBDScaleformPatcher.obj" "%~dp0DBDScaleformPatcher.exp" "%~dp0DBDScaleformPatcher.lib" 2>nul
exit /b 0
