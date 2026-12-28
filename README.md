Your app's passwords and keys sit in a `.env` file, and sooner or later a copy of that file ends up somewhere it shouldn't. With
Supprocom.Secrets, the values in it are encrypted and the key is kept elsewhere, so the copy is useless. When you outgrow the file, move to
Azure Key Vault by changing one line in `.env`. Your code stays the same.

## Install

Supprocom.Secrets runs on Linux and Windows. macOS isn't supported.

```shell
dotnet add package Supprocom.Secrets
```

```csharp
builder.Configuration.AddSupprocomSecrets();
```

Put a template in your project, `Environment/.env.template`, with every name and only harmless values. It's never encrypted:

```
# Mail server
Mail__Password=
Mail__Port=25
```

The first start turns it into `Environment/.env` beside the built app. Type the real values there:

```
# Mail server
Mail__Password='made-up'
Mail__Port=25
```

`builder.Configuration["Mail:Password"]` reads the first one. It's an ordinary `.env`: comments, quotes, `export` and values over several
lines all work.

## What happens to the file

Every start encrypts the values that are still plain text. Names, comments and order stay as they are:

```
# Mail server
Mail__Password="encrypted:v1:e17d39eb:bgCVfuAct+ELhnc68SnUwDB0…"
```

- **To change a value,** type the new one over it. The next start encrypts it.
- **In a comment,** what follows `NAME=` is encrypted too, such as `#OLD_PASSWORD=made-up`. The rest of a comment stays readable, so don't write
  a password there in another way, such as `password: made-up`.
- **Copies such as `.env.bak`** aren't touched, but the app names them at every start until you delete them or move them away.
- **While you develop,** a plain file stays plain. That's when `DOTNET_ENVIRONMENT` or `ASPNETCORE_ENVIRONMENT` is `Development`.
- **To keep a plain file everywhere,** use `AddSupprocomSecrets(new() { File = { Protection = SecretFileProtection.None } })`.

The key is created in the data folder of the account that runs the app. The app tells you where. Back it up: without it, the values can't be
read. A program running as the same account, or an administrator, can read the key. Encryption can't prevent that.

To change the key, call `await new SupprocomSecretFileStore(options).ChangeKeyAsync()`, unless the app gets its key from `SUPPROCOM_SECRETS_KEY` or a key store of its own. The old key stays, because old copies of the file need it. If the key has leaked, change the passwords too.

## Move to Azure Key Vault

Add the adapter once:

```shell
dotnet add package Supprocom.Secrets.AzureKeyVault
```

Then add one line to `.env`. Remove it to go back.

```
SUPPROCOM_SECRET_SOURCE=azure-keyvault://<your-vault>
```

- **No `.env` at all?** Set the same line as an environment variable.
- **If installations should be able to get a store later, without a new build,** set `options.InstalledProvidersDirectory = "SecretProviders"`. To add the store, publish a class library that references the adapter's package and sets `<SupprocomWriteInstalledProviders>true</SupprocomWriteInstalledProviders>`, and copy the output into `SecretProviders/azure-keyvault/` beside the app.
- **Sign-in** is Azure's standard one: a managed identity, `az login` or the `AZURE_…` variables.
- **If both have a setting,** the vault's value is used, and the app names the settings in `.env` that aren't.
- **If a secret can't be read,** the app doesn't start, and the error says why: sign-in, access, no such vault or no answer.
- **A secret that is disabled in the vault** stops the start too. To start without such secrets, set `options.AllowDisabledProviderSecrets = true`. The app then names them at every start.
- **To save a setting from the app,** its account needs write access to the vault, for example the role Key Vault Secrets Officer. With that role
  it can change and delete every secret in the vault, so give it only to an app that saves.

Key Vault names allow only letters, digits and dashes:

| In `.env` | In the vault |
|---|---|
| `Mail__Password` | `Mail--Password` |
| `my-key` | `my-key` |
| `API_KEY` | `API-x5F-KEY` |

## Apps you install on other people's machines

The app creates its own settings and key, offline, with nobody there to manage them. The template becomes
the first `.env`. Save a setting from the app like this:

```csharp
await app.Configuration.SaveSecretAsync("Mail:Password", password);
```

It's saved where the app reads it from: in the vault if this installation uses one, otherwise in `.env`. `DeleteSecretAsync` deletes a setting.
After a save into a vault, the setting's old line in `.env` stays, unused. To have it removed, set `options.RemoveOverriddenLineOnSave = true`, or
`SUPPROCOM_REMOVE_OVERRIDDEN_LINE_ON_SAVE=true` on one installation.

## Containers

A key created inside a container is lost with it, so the app stops at the start and asks for one. Set `SUPPROCOM_SECRETS_KEY` to 32 random
bytes in Base64, for example from `openssl rand -base64 32`, or point `options.File.InstallationKeyPath` to a mounted file.

To change a key that is in `SUPPROCOM_SECRETS_KEY`, set `SUPPROCOM_SECRETS_OTHER_KEY` to the new one and restart. Then swap the two variables and restart again. The app says at the start when the second one can go.

## Upgrading from 0.1.x to 0.2.0

Your settings keep their values, apart from three kinds of line in a plain file, listed below. These things change the first time the app
starts:

| What you'll see | Why, and what to do |
|---|---|
| The values in `.env` are encrypted, and other programs can't read them | This is now the default, except when the environment is `Development`. For a plain file, set `options.File.Protection = SecretFileProtection.None;`. The next start turns an encrypted file back into a plain one. |
| `.installation.key` is gone from the app's folder | It moved to the data folder of the account that runs the app, because a copy of the folder could be read with it. If the app can't move it, it says so at every start. |
| `.env` is text again if you used protection | Only the values are encrypted now. The old file is kept beside it, encrypted, as `.pre-supprocom-upgrade-…`. |
| Old `.pre-supprocom-import-…` and `.unreadable-…` files are encrypted | They held your settings in plain text. `SupprocomSecretFileStore.ReadKeptCopyAsync` reads them. If others could read that folder before, change the passwords in it. |
| A `SUPPROCOM_LOCAL_OPTIONS={…}` block became ordinary lines | `{"Mail":{"Port":25}}` is now `Mail__Port="25"`. |
| The app names files such as `.env.bak` or `.dev.env` at every start | They hold settings in plain text beside the encrypted file. Delete them or move them away. |
| The app stops in a container | A key created inside a container is lost with it. Set `SUPPROCOM_SECRETS_KEY`, or `InstallationKeyPath` to a mounted file, or turn protection off. |
| The app stops because there is no `.env` | It used to start without settings. Create the file, set `SUPPROCOM_SECRET_SOURCE`, or set `options.File.Optional = true;`. |

In a plain `.env`, these are now read as other `.env` tools read them:

| Line | 0.1.x | 0.2.0 |
|---|---|---|
| `A='abc'` | `'abc'` | `abc` |
| `A=abc # note` | `abc # note` | `abc` |
| `export A=abc` | an error | `abc` |

A file that 0.1.x had encrypted keeps its old meaning.

For apps that use a provider:

- Ordinary lines may stand beside `SUPPROCOM_SECRET_SOURCE`. If the provider has the same setting, the provider's value is used and the app names
  it. The old block used to win over the provider.
- `SUPPROCOM_SECRET_SOURCE` may also be an environment variable. 0.1.x ignored it.
- `ProviderLoadTimeout` is used exactly as you set it. Zero or less is refused; `Timeout.InfiniteTimeSpan` means no limit.

For code that uses the file store:

- Saving never resets a damaged file. It refuses, and leaves the file as it is. `QuarantineAndRestoreTemplate` applies only when settings are loaded.
- `options.OnNotice` receives every import, reset, upgrade and key problem. Without it, they go to the standard error stream.
- `options.File.Protection` can now be `null`, which means the default above. Code that sets it still compiles; code that reads it may not.

## Commercial license

You can already use and fork everything for free under the AGPL-3.0.
The Supprocom Commercial License: use every Supprocom .NET library in closed-source products, while your subscription is ongoing.
Tiers, prices and checkout: https://supprocom.mkn8rn.com/
