@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\VC98\Bin\VCVARS32.BAT" > NUL
cl /nologo /TC /W1 /Feimp.exe imp.c
