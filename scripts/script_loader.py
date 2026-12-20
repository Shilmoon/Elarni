"""Load a script of this folder that has no .py suffix, such as check-linux-container, as a module for its tests."""
import importlib.machinery
import importlib.util
from pathlib import Path


def load_script(name):
    """A new module from scripts/<name>, named with underscores for dashes; each call runs the script's top level."""
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_'), str(Path(__file__).with_name(name)))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module
