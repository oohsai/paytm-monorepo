# PayTM wallet

A Turborepo monorepo for a small wallet product. It is a learning project: the bank is a mock.

| Path | Contents |
| --- | --- |
| `apps/user-app` | Wallet: sign up, add money, send money, history. Port 3001. |
| `apps/merchant-app` | Merchant sign-in with Google. Port 3000. |
| `packages/db` | Prisma schema, migrations and wallet logic. |
| `packages/ui` | Shared React components. |

The database stores all amounts in paise.

## Local setup

You need Node.js 22.18 or later and PostgreSQL.

```sh
npm ci
cp apps/user-app/.env.example apps/user-app/.env
cp apps/merchant-app/.env.example apps/merchant-app/.env
# Fill in the values in both files.
DATABASE_URL=postgresql://... npm run db:migrate
npm run dev
```

## Docker

Create a `.env` file in the repository root:

```sh
POSTGRES_PASSWORD=   # letters and digits only
NEXTAUTH_SECRET=
BANK_WEBHOOK_SECRET=
MOCK_BANK=true       # local demonstration only
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
```

```sh
docker compose up --build
```

## Checks

```sh
npm run lint
npm run typecheck
TEST_DATABASE_URL=postgresql://... npm test   # deletes all rows in this database
npm run build
```

## Bank webhook

`POST /api/webhook/bank` on the user app.

```json
{ "token": "<payment token>", "amount": 50000, "status": "Success" }
```

Send the header `x-bank-signature`. Its value is the hex HMAC-SHA256 of the raw body, with `BANK_WEBHOOK_SECRET` as the key. A repeated call does not credit the money again.

## Before real use

- Do not set `MOCK_BANK`. Connect a real payment provider, which also needs code to send it the payment token.
- Put the apps behind a proxy that ends TLS.
- Move the sign-in rate limit to a shared store. It is in memory and applies to one instance.
- Add phone number verification (OTP) and a password reset.
- Existing accounts that have a password shorter than 8 characters cannot sign in.
- Add database backups, log collection and monitoring. `GET /api/health` checks the database.
