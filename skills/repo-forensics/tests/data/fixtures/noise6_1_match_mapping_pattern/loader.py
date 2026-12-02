import importlib


def load(prefs):
    module_name = 'json'
    match prefs:
        case {'module': module_name}:
            pass
    return importlib.import_module(module_name)
