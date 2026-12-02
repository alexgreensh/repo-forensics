import importlib

module_name = 'json'
for module_name in ['json', 'math']:
    mod = importlib.import_module(module_name)
