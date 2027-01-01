from pprint import pformat

from pygments import highlight
from pygments.formatters import Terminal256Formatter
from pygments.lexers import PythonLexer

import kestrel

print("Local parameters:", highlight(pformat(kestrel.query_system_parameters()), PythonLexer(), Terminal256Formatter()))
print(
    "USB device parameters:",
    highlight(pformat(kestrel.get_usb_device().query_system_parameters()), PythonLexer(), Terminal256Formatter()),
)
