# iam-expiry

Lists time-limited AWS IAM access: what expired and was never cleaned up, what is about to end, and what was meant to end but didn't.

It is read-only. It makes one AWS call, `iam:GetAccountAuthorizationDetails`, and has no dependencies besides the AWS CLI.

```
$ iam-expiry --utc
STATUS   ENDS                       WHO                  POLICY               NOTES
OVERDUE  2026-12-16 00:00  15d ago  user/vendor-audit    (tag expires)        not enforced by AWS
EXPIRED  2026-12-20 03:00  10d ago  user/contractor-ana  db-tunnel (inline)
EXPIRED  2026-12-28 00:00  3d ago   role/migration-2026  cutoff (inline)      removing this Deny restores access
SOON     2027-01-05 03:00  in 5d    role/oncall-write    prod-write (inline)

1 overdue, 2 expired, 1 soon, 0 active
```

## Usage

Requires Python 3.10+ and the AWS CLI, signed in.

```bash
python3 iam_expiry.py                  # current profile
python3 iam_expiry.py --profile prod --days 30
python3 iam_expiry.py --check          # exit 1 if anything needs attention
python3 iam_expiry.py --json
```

To get an `iam-expiry` command:

```bash
uv tool install git+https://github.com/FranciscoZanonDP/iam-expiry
```

To scan without AWS access, save the data first and pass it with `--input`:

```bash
aws iam get-account-authorization-details --filter User Role Group LocalManagedPolicy --output json > iam.json
python3 iam_expiry.py --input iam.json
```

That file describes every permission in the account. Don't commit it.

## Statuses

| Status | Meaning |
| --- | --- |
| `OVERDUE` | A tag says the access should have ended, but no policy ends all of it. **It probably still works.** |
| `EXPIRED` | A policy already ends it. The leftover can be cleaned up. |
| `SOON` | Ends within `--days` (14 by default). |
| `ACTIVE` | Ends later than that. |

## What it looks at

- `Allow` statements that stop at a date, and `Deny` statements that start at one, using `aws:CurrentTime` or `aws:EpochTime`.
- Inline policies, customer managed policies and role trust policies.
- Tags on users and roles such as `expires`, `expiry`, `expiration` or `valid-until`. Add your own with `--tag`. A date without a time counts until the end of that day in UTC.

Before you delete an expired `Deny`, check what else is attached. The `Deny` may be the only thing blocking access, so removing it first restores that access.

## Limits

- It doesn't cover IAM Identity Center, resource policies (such as S3 or KMS), service control policies or permissions boundaries.
- An `EXPIRED` row is about that policy. The same user or role can have other access with no end date.
- A `Deny` with both a start and an end date is reported as a warning, not evaluated.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Related

[pg-expiry](https://github.com/FranciscoZanonDP/pg-expiry) does the same for PostgreSQL roles.

## License

[MIT](LICENSE)
