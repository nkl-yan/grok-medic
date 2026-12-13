# Contributing

## Running tests locally

No external packages are needed on Python 3.9+:

```bash
python3 -m unittest discover -v
python3 -m grok_medic audit --fail-on moderate
```

## Guidelines

- Keep runtime imports strictly within the Python standard library.
- Include unit tests under `tests/` when adding log formats or diff rules.
- Ensure existing CLI flags and function parameters remain backward compatible.
