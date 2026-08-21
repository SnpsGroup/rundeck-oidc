%{--
  Copyright 2026 SnpsGroup

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.

  Sanitized OIDC failure page: generic message only. The reason code comes from a
  server-side allow-list and the correlation identifier is validated or generated;
  claims, issuer, authorization code, state, tokens and stack traces are never
  rendered here.
--}%
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Sign-in failed</title>
    <style>
        body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; }
        .oidc-card { background: #ffffff; border: 1px solid #dddddd; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); max-width: 24rem; width: 100%; padding: 2rem; box-sizing: border-box; }
        .oidc-card h1 { font-size: 1.25rem; margin: 0 0 0.5rem 0; }
        .oidc-card p { color: #555555; }
        .oidc-detail { margin: 1.5rem 0; padding: 0.75rem 1rem; background: #f9f2f2; border: 1px solid #e0cccc; border-radius: 6px; }
        .oidc-detail dt { font-weight: 600; font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: #7a5454; margin-top: 0.5rem; }
        .oidc-detail dd { margin: 0.1rem 0 0 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.9rem; overflow-wrap: anywhere; }
        .oidc-back { display: inline-block; margin-top: 1rem; color: #2e6da4; }
    </style>
</head>
<body>
    <div class="oidc-card">
        <h1>Sign-in failed</h1>
        <p>Authentication with the identity provider could not be completed. Contact your administrator if the problem persists.</p>
        <dl class="oidc-detail">
            <dt>Reason</dt>
            <dd>${reasonCode.encodeAsHTML()}</dd>
            <dt>Reference</dt>
            <dd>${correlationId.encodeAsHTML()}</dd>
        </dl>
        <a class="oidc-back" href="${g.createLink(controller: 'user', action: 'login')}">Back to sign in</a>
    </div>
</body>
</html>
