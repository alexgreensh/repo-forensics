import importlib

module_name = 'json'


def set_from(prefs):
    global module_name
    module_name = prefs['module']


mod = importlib.import_module(module_name)
