import importlib


def outer(prefs):
    module_name = 'json'

    def inner():
        nonlocal module_name
        module_name = prefs['module']

    inner()
    return importlib.import_module(module_name)
