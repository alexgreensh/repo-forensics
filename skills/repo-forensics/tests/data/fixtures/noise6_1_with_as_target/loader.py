import importlib

module_name = 'json'
with open('cfg.txt') as module_name:
    mod = importlib.import_module(module_name)
