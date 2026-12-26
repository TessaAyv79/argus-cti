"""Paths, configuration and small helpers shared by all modules. Standard library only."""
import json, os, pathlib, datetime, hashlib
PKG = pathlib.Path(__file__).resolve().parent
DATA = PKG / "data"
STATE = pathlib.Path(os.environ.get("ARGUS_STATE", PKG.parent / "state"))
def load(name):
    with open(DATA / name, encoding="utf-8") as f: return json.load(f)
def now(): return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def sha(text): return hashlib.sha256(text.encode("utf-8")).hexdigest()
