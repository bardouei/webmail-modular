# Contributing

Branch from current `main` and open a pull request. Identify the affected deployment mode and include a sanitized example of the expected output. Keep mailbox credentials, real configuration, state and backups out of commits.

## Offline tests

From the repository root, run the following with Python 3.9 or newer.

```sh
python3 -m compileall -q mailctl.py mailstack
python3 -B -m unittest discover -s tests -v
```

The tests load [domain](mail.example.json) and [demo](mail.demo.example.json) examples into a temporary directory, substitute an address for validation and check the generated DNS and proxy text. They make no network requests and require no Docker daemon. Use synthetic data for new cases. A change to deployment behavior should explain any additional manual checks separately.

## Versioning

Record configuration, saved state and backup format changes under [Unreleased](CHANGELOG.md#unreleased). For a release, use a major version for an incompatible upgrade, a minor version for compatible functionality and a patch version for fixes. Document migration and restore steps for changes to stored data. List upstream image versions separately.
