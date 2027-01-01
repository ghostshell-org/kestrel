# kestrel-python

Python bindings for [Kestrel](https://kestrel.re).

# Some tips during development

To build and test your own wheel, do something along the following lines:

```
set KESTREL_VERSION=16.0.1-dev.7 # from C:\src\kestrel\build\tmp-windows\kestrel-version.h
set KESTREL_EXTENSION=C:\src\kestrel\build\kestrel-windows\x64-Release\lib\python3.10\site-packages\_kestrel.pyd
cd C:\src\kestrel\kestrel-python\
pip wheel .
pip uninstall kestrel
pip install kestrel-16.0.1.dev7-cp34-abi3-win_amd64.whl
```
