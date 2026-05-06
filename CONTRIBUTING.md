# Contributing

Thanks for taking the time to look at Levee.

## Reporting bugs

Open an issue on GitHub with:
- What you ran (`./start.sh up`, attack parameters, etc.)
- What you expected
- What you saw — copy from `./start.sh logs` and `curl http://localhost:5001/api/stats` if relevant
- Your platform (`docker version`, OS)

## Suggesting changes

- For small fixes (typos, obvious bugs): open a PR directly.
- For larger changes (new algorithm, protocol support, dashboard UI): open
  an issue first so we can agree on shape before you spend time on it.

## Local development

```sh
git clone git@github.com:aakri0/Levee.git
cd Levee
./start.sh up
```

Iterating on the mitigation code:

```sh
docker compose up --build -d mitigation
./start.sh logs
```

Running the unit/integration sanity checks (no test framework, just inline):

```sh
python3 -c "
import sys; sys.path.insert(0, 'mitigation')
from bloom_filter import BloomFilter
from leaky_bucket import LeakyBucketRegistry
bf = BloomFilter(1000, 3); bf.add('1.2.3.4')
assert '1.2.3.4' in bf and '9.9.9.9' not in bf
b = LeakyBucketRegistry(capacity=5, leak_rate=0.001)
assert sum(b.add('a') for _ in range(10)) == 5
print('OK')
"
```

## Code style

- Standard library + scapy + flask. Avoid pulling in new dependencies
  unless the value is clear.
- Type hints where they help readability. Don't bother for one-line
  helpers.
- No comments that just restate the code. Comments are for the *why*,
  especially when behavior would surprise a reader.
- One concern per module. The current split is intentional — keep it.

## Commit messages

- Imperative mood ("add X", not "added X" or "adds X").
- Subject line under 70 characters.
- Body if it needs one — explain the *why*.

## License

By contributing, you agree your contributions are licensed under the MIT
License (see [LICENSE](LICENSE)).
