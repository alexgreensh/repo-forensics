import importlib

module_name = 'json'


def helper():
    from preferences import module_name
    return module_name


formatter = importlib.import_module(module_name)
