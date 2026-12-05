@echo off
rem Live demo traffic. Start the dashboard first, then Start a session ^> Capture live.
rem   attack check                      test that capture works
rem   attack learn                      record "normal" for the statistical detector (90 s)
rem   attack burst                      connection flood
rem   attack brute                      repeated failed connections
rem   attack scan                       port scan
rem   attack flood                      volume flood (3 MB/s for 12 s)
rem   attack flood --rate 0.5           slow flood: stays under the limit, no volume rule alert
rem   attack burst --count 40 --rate 4  few connections: stays under the burst limit
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" goto no_venv
if "%~1"=="" goto usage
if /i "%~1"=="check" goto direct
if /i "%~1"=="learn" goto direct
if /i "%~1"=="demo" goto direct
".venv\Scripts\python.exe" -m lab.live run %*
goto end

:direct
".venv\Scripts\python.exe" -m lab.live %*
goto end

:usage
echo Usage: attack check ^| learn ^| demo ^| burst ^| brute ^| scan ^| flood ^| normal
echo Options: --rate N   --count N   --seconds N
goto end

:no_venv
echo The project is not set up yet. Run setup_netsentinel.bat first.

:end
