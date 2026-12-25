@echo off

echo Compiling Log4c Socket Server Project...

REM Set compiler flags
set CXXFLAGS=/EHsc /W3 /D_CRT_SECURE_NO_WARNINGS

REM Set include directories
set INCLUDES=/I.

REM Set library directories and libraries (adjust as needed)
set LIBS=user32.lib ws2_32.lib

REM Compile all cpp files
echo Compiling source files...
cl %CXXFLAGS% %INCLUDES% Log4c.cpp LogServer.cpp LogTest.cpp %LIBS%

if %ERRORLEVEL% equ 0 (
    echo Compilation successful!
    echo Run with: LogTest.exe -server -client -port 9000
) else (
    echo Compilation failed!
)