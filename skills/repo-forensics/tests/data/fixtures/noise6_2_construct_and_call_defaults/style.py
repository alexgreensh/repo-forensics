import os


class Formatter:
    def __new__(cls, *args, **kwargs):
        return object.__new__(cls)


class Pretty(Formatter):
    def defaults(self):
        return os.environ.copy()
