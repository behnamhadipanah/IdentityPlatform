# User guide

English · [فارسی](user-guide.fa.md)

How to create users, how they sign in, how to manage the platform, and how to connect a new website. Button and field
names are the ones on screen. To see the pages in Persian, press **فارسی** in the side navigation or at the top of the
sign-in page.

- [The basics](#the-basics)
- [1. Create users](#1-create-users)
- [2. Sign in](#2-sign-in)
- [3. Manage the platform](#3-manage-the-platform)
- [4. Connect a new website](#4-connect-a-new-website)
- [Common problems](#common-problems)

## The basics

| Word | Meaning | Example |
| --- | --- | --- |
| Tenant | A customer or product | `acme` |
| Realm | A separate set of users, roles and websites inside a tenant | `main` |
| Client | A website or app that uses the platform for sign-in | `acme-web` |
| Role | What a user may do. Your website reads it and decides | `editor` |
| Issuer | The address of a realm. Your website needs it | `https://id.example.com/tenants/acme/realms/main` |

Users belong to one realm. A user of realm A can't sign in to a website connected to realm B.

This guide uses these addresses. Replace them with your own:

| Page | Address | Who uses it |
| --- | --- | --- |
| Admin Console | `https://admin.example.com` | Administrators |
| Account Console | `https://account.example.com` | Users, for their own password and devices |
| Sign-in page | `https://id.example.com` | Everyone, but only by pressing "Sign in" on a website |

If the platform isn't installed yet, start with [the deployment guide](operations/deployment.md).

## 1. Create users

First open the realm in the Admin Console: **Tenants** → the tenant → the realm.

### An administrator adds the user

1. Open **Users** and press **Add user**.
2. Enter a **Username**. It can't be changed later. An **Email** is optional, but the user needs one to reset a
   forgotten password.
3. Tick **Email is verified** if you know the address is right. If the realm requires verified emails, a user without
   this tick must open an emailed link before signing in, and a user with no email can't sign in at all.
4. Enter an **Initial password**, at least 12 characters unless the realm says otherwise. You can leave it empty and set
   it later.
5. Press **Create user**. The user's page opens.
6. Under **Roles**, tick the roles this user needs.

Give the password to the user yourself, because the platform doesn't email it. It also doesn't force a change at the
first sign-in, so ask the user to change it.

### Users sign up themselves

1. Open **Settings** and tick **Users can create an account**.
2. To check email addresses, also tick **Users must verify their email**. This needs an email server (`SMTP_*` in the
   [deployment guide](operations/deployment.md#4-configure-the-server-first-time-only)). Without one, nobody receives the link.
3. Press **Save settings**.

The sign-in page now shows **Create an account**. The user enters an email, a username and a password; the names are
optional. Then they go straight on to the website, or to their inbox if emails must be verified. The link works once,
for 12 hours. A user who signs up has no roles until you assign them.

### Other ways

| Way | When to use it | Where |
| --- | --- | --- |
| Company sign-in (OpenID Connect or SAML) | Users already have an account at another provider. Theirs is created here on the first sign-in | **Identity providers** |
| Directory sync (SCIM) | Microsoft Entra ID or Okta should add and remove users | **Provisioning** |
| Management API | Your own program creates users | [README](../README.md#management-api-apiv1) |

## 2. Sign in

1. The user opens your website and presses its sign-in button.
2. The website sends them to the platform's sign-in page.
3. They enter their username or email, and their password, then press **Sign in**.
4. If two-step verification is on, they enter the 6-digit code from their authenticator app. The first time, they scan a
   QR code to set it up.
5. The platform sends them back to the website, signed in.

If they then open another website of the same realm in the same browser, they don't need to enter the password again.

| Situation | What the user does |
| --- | --- |
| Forgot the password | Press **Forgot password?** and open the emailed link within 30 minutes. It shows only when the administrator turned it on. Otherwise, ask an administrator for a new password |
| Too many wrong passwords | After 5 wrong tries, wait 15 minutes, or ask an administrator to press **Unlock** |
| No password | Press **Sign in with a passkey**, if the realm offers passkeys and the user has one |

### Change a password or see devices

The Account Console has **Personal info**, **Signing in** (password, two-step verification, passkeys, linked accounts)
and **Devices** (see where you are signed in, and sign out other devices).

One Account Console serves one realm. The standard installation connects it to the platform's own `master` realm, so
it works for administrators. For your website's users, run a second one for their realm; the
[UI README](https://github.com/behnamhadipanah/IdentityPlatform.ui#status) says how.

## 3. Manage the platform

Sign in to the Admin Console with the administrator account that was chosen during installation.

There are two kinds of administrator:

| Administrator | Can do |
| --- | --- |
| Platform admin | Everything, in every tenant |
| Tenant administrator | Everything inside their own tenant's realms, and nothing outside |

### Add an administrator

Administrators are users of the platform's `master` realm.

1. Open the `platform` tenant and its `master` realm. Add the person under **Users**, as in [section 1](#1-create-users).
2. For a **platform admin**, tick the role `platform-admin` on their page. That's all.
3. For a **tenant administrator**, copy the **ID** from their page. Go to **Tenants**, open the tenant, paste the ID under
   **Tenant administrators** and press **Add administrator**.

Turn on two-step verification for administrators: in the `master` realm's **Settings**, enter `platform-admin` in **Roles that
need two-step verification**, or tick **Every user needs two-step verification** to cover tenant administrators too.

### Everyday tasks

| Task | Where |
| --- | --- |
| Find a user | **Users**, then search by username, email or name |
| Set a new password | User's page → **Set password** |
| Release a locked user | User's page → **Unlock** |
| Block a user but keep the account | User's page → **Disable** |
| Remove a user for good | User's page → **Delete**. This can't be undone |
| Sign a user out | User's page → **Sessions** → **Sign out everywhere** |
| User lost their phone | User's page → **Credentials** → **Remove authenticator** |
| Create a role | **Roles** → name → **Add role** |
| Give a user a role | User's page → **Roles** → tick it |
| Give a group a role | **Roles** → the role → **Groups** → tick the group |
| Create a group | **Groups** → name → **Add group**. Members are added through the API or SCIM; the console has no page for it yet |
| See who did what | **Audit** for one realm, **Platform audit** for everything |

A role change reaches a website when the user's next token is issued, normally within 5 minutes.

### Realm settings worth knowing

They are all under **Settings**.

| Setting | Default | Notes |
| --- | --- | --- |
| Minimum password length | 12 | 8 or more |
| Failed sign-ins before lockout | 5 | Then locked for 900 seconds (15 minutes) |
| SSO session idle | 1800 s (30 minutes) | Signed out after this long without activity |
| SSO session max | 36000 s (10 hours) | Must sign in again after this, even if active |
| Users can create an account | Off | See [section 1](#users-sign-up-themselves) |
| Users can reset a forgotten password | Off | Needs an email server |
| Every user needs two-step verification | Off | Users set it up at their next sign-in |
| Offer passkeys | Off | Doesn't work when the platform runs on an IP address |

> **Careful:** **Suspend realm**, and **Suspend** or **Disable** on a tenant, stop sign-in for all of its users at once.

## 4. Connect a new website

You register the website once in the Admin Console, then add a few lines of code to the website.

### Step 1. Choose a realm

- **Same users as an existing website:** open that website's realm and go to step 2.
- **Its own users:** open or create a tenant (**Tenants** → **New tenant**; only platform admins can), then press **New realm**.

The **Slug** becomes part of the address and can't be changed later. Use lowercase letters, digits and dashes.

### Step 2. Register the website

Open **Clients**, press **Register client** and fill in:

| Field | What to enter | Example |
| --- | --- | --- |
| Protocol | OpenID Connect | |
| Client ID | A short name for the website | `acme-web` |
| Type | **Public** if the code runs in the browser (Angular, React, plain JavaScript) or is a mobile app. **Confidential** if a server handles sign-in (ASP.NET, PHP, Node) | Public |
| Display name | The website's name | `Acme website` |
| Grant types | Keep both ticks: Authorization code and Refresh token | |
| Redirect URIs | The page users return to after signing in | `https://www.acme.com/callback` |
| Post-logout redirect URIs | The page users return to after signing out | `https://www.acme.com/` |
| Allowed web origins (CORS) | For browser websites: the address with no path and no `/` at the end | `https://www.acme.com` |
| Allowed scopes | Keep `openid profile email` | |
| Audiences | The name of your API, if the website has one | `acme-api` |

Press **Register**. A confidential client gets a secret that is **shown only once**. Copy it into the server's settings. Never
put it in browser code or in Git.

Redirect addresses must match exactly, including the `/` at the end. They must use `https`; `http` works only for
`localhost`. To develop on your computer, add a second line such as `http://localhost:4200/callback`.

### Step 3. Add sign-in to the website

Every OpenID Connect library works. Give it the **Issuer** (from the realm's **Settings**), the client ID, the redirect
address and the scopes `openid profile email`. It must use the authorization code flow with PKCE.

This is a complete browser example with [oidc-client-ts](https://github.com/authts/oidc-client-ts). Install it with
`npm install oidc-client-ts` and copy `node_modules/oidc-client-ts/dist/browser/oidc-client-ts.min.js` next to the
page. The server must return this page for `/callback` too.

```html
<button id="login">Sign in</button> <button id="logout">Sign out</button>
<pre id="user"></pre>
<script src="/oidc-client-ts.min.js"></script>
<script>
  const site = window.location.origin;
  const manager = new oidc.UserManager({
    authority: 'https://id.example.com/tenants/acme/realms/main', // the realm's issuer
    client_id: 'acme-web',
    redirect_uri: site + '/callback',
    post_logout_redirect_uri: site + '/',
    response_type: 'code',
    scope: 'openid profile email',
    extraQueryParams: { ui_locales: 'en' }, // 'fa' opens the sign-in page in Persian
  });

  async function start() {
    if (window.location.pathname === '/callback') {
      await manager.signinRedirectCallback();
      window.history.replaceState(null, '', '/');
    }
    const user = await manager.getUser();
    document.getElementById('user').textContent =
      user ? 'Hello ' + user.profile.preferred_username : 'Not signed in';
  }

  document.getElementById('login').onclick = () => manager.signinRedirect();
  document.getElementById('logout').onclick = () => manager.signoutRedirect();
  start();
</script>
```

### Step 4. Protect the website's API

Skip this if the website has no API. The browser sends the access token with each request, as
`Authorization: Bearer <token>`. The API must check it: the right issuer, the right audience (`acme-api` above) and a
valid signature. The user's roles are in the `roles` claim.

[Integrating an application](integrating-applications.md) has the ASP.NET Core code and the full list of checks.

### Step 5. Test it

1. Add a test user to the realm and give them a role.
2. Open the website in a private browser window and press its sign-in button.
3. Sign in, and check that you come back to the website with the right name.
4. Sign out, and check that the website asks you to sign in again.

## Common problems

| What you see | Reason and fix |
| --- | --- |
| **Cannot sign in** as soon as the sign-in page opens | The website's redirect address isn't registered exactly. Compare every character with **Redirect URIs**. Or the client ID is wrong, or the client is disabled |
| Users return to the website but aren't signed in, and the browser console shows a CORS error | Add the website's address to **Allowed web origins (CORS)**, with no `/` at the end |
| "Invalid username or password" with the right password | The account is locked, disabled or in another realm. The page doesn't say which, on purpose. Check the user's page and **Audit** |
| "Verify your email address before signing in" | The user must open the emailed link. An administrator can tick **Email is verified** instead |
| No emails arrive | No email server is set, or its settings are wrong. Check `SMTP_*` |
| The API answers 401 | The audience in the API and in **Audiences** differ, or the API uses the wrong issuer |
| The user has a role, but the website doesn't see it | The old token is still in use. Sign out and in again |
| Client secret lost | Client's page → **Rotate secret**. The old one stops working at once |
