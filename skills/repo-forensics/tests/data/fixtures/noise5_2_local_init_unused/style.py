import os


class Formatter:
    def __init__(self, name='plain'):
        self.name = name


class Pretty(Formatter):
    def defaults(self):
        return os.environ.copy()
