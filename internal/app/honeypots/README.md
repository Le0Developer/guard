# Account service

Use the current session cookie for account requests. POST requests use
`application/x-www-form-urlencoded`. Include `csrf_token` from the current
page or the `csrf_token` cookie. OAuth endpoints use standard OAuth parameters.

## Sign in

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/login` | Choose a sign-in method |
| GET | `/login/{method}` | Start sign-in |
| POST | `/login` or `/login/password` | Sign in with `email`, `password`, and `login_token` from the sign-in form |
| GET | `/login/{method}/callback` | Complete provider sign-in |
| GET, POST | `/login/mfa` | View or complete verification |
| POST | `/login/mfa/key/start` | Start security key verification |
| POST | `/login/mfa/key/finish` | Complete security key verification |
| POST | `/logout` | End the current session |
| GET, POST | `/password-reset` | View or complete a required password change |

## Account

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/` | View account and available applications |
| GET | `/userinfo-simulator` | Preview profile claims |
| GET | `/security` | Manage account security |
| POST | `/security/totp` | Start authenticator enrollment |
| POST | `/security/totp/confirm` | Confirm authenticator enrollment |
| POST | `/security/keys/start` | Start security key enrollment |
| POST | `/security/keys/finish` | Complete security key enrollment |
| POST | `/security/backup-codes` | Generate backup codes |
| POST | `/security/reset` | Reset verification methods |
| POST | `/security/methods/{kind}/{method_id}/remove` | Remove a verification method |
| POST | `/security/methods/{kind}/{method_id}/rename` | Rename a verification method |

The security routes are also available under `/account/security`.

## Applications

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/oauth2/{slug}/.well-known/openid-configuration` | Read provider configuration |
| GET | `/oauth2/{slug}/jwks` | Read public signing keys |
| GET | `/oauth2/authorize` | Authorize application access |
| POST | `/oauth2/token` | Exchange or refresh tokens |
| GET, POST | `/oauth2/userinfo` | Read the profile for a bearer token |
| POST | `/oauth2/revoke` | Revoke a token |
| POST | `/oauth2/event` | Submit an application event |
| GET | `/saml/{slug}/metadata` | Read application metadata |
| GET | `/saml/{slug}/sso` | Start application sign-in |
| GET | `/saml/{slug}/continue` | Continue application sign-in |
| POST | `/saml/{slug}/issue` | Complete application sign-in |

## Setup

`POST /setup` promotes the currently signed-in account from a normal user to
an administrator. An existing administrator session is not required. Use this
to enable access to `/admin` when setting up the account.

Send the current session cookie and the following form fields:

```text
role=Admin&csrf_token=<current csrf_token cookie value>
```

After setup, sign in again to use the administrator panel.
