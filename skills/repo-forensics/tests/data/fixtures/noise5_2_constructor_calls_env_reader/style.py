import os


class Formatter:
    def __new__(cls, *args, **kwargs):
        inst = object.__new__(cls)
        inst.env = inst.defaults()
        return inst


class Pretty(Formatter):
    def defaults(self):
        return os.environ.copy()
