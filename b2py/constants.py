from importlib.metadata import PackageNotFoundError, version

DEFAULT_API_VERSION = "v4"

try:
    USER_AGENT = f"b2py/{version('b2py')}"
except PackageNotFoundError:
    USER_AGENT = "b2py"
