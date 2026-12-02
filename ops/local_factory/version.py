"""CDB local automation factory scheduler: orchestration only.

It triggers and supervises the certified local publication components. It never publishes, never writes
release authority and holds no credentials. See docs/ops/LOCAL_FACTORY_SCHEDULER.md.

Note: this package intentionally has no __init__.py/__main__.py. The repo's .gitignore (`_*.py`) excludes
underscore-named files, so they would silently be missing from a git archive/clone. It works as a namespace
package; the entry point is `python -I -B ops/local_factory/cli.py`.
"""
VERSION = "1.0.0"
