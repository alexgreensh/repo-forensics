import importlib
from preferences import module_name
formatter = importlib.import_module(module_name)
fallback_name = 'json'
