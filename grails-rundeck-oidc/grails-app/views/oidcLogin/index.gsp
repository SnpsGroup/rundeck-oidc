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
--}%
<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="Cache-Control" content="no-store">
    <title>Sign in</title>
    <style>
        body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; margin: 0; display: flex; min-height: 100vh; align-items: center; justify-content: center; }
        .oidc-card { background: #ffffff; border: 1px solid #dddddd; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); max-width: 24rem; width: 100%; padding: 2rem; box-sizing: border-box; }
        .oidc-card h1 { font-size: 1.25rem; margin: 0 0 0.5rem 0; }
        .oidc-card p { color: #555555; margin: 0 0 1.5rem 0; }
        .oidc-providers { list-style: none; margin: 0; padding: 0; }
        .oidc-providers li + li { margin-top: 0.75rem; }
        .oidc-providers a { display: block; padding: 0.75rem 1rem; border: 1px solid #255d8f; border-radius: 6px; background: #2e6da4; color: #ffffff; text-decoration: none; text-align: center; font-weight: 600; }
        .oidc-providers a:hover, .oidc-providers a:focus { background: #255d8f; }
    </style>
</head>
<body>
    <div class="oidc-card">
        <h1>Sign in</h1>
        <p>Select an identity provider to continue.</p>
        <ul class="oidc-providers">
            <g:each in="${providers}" var="provider">
                <li>
                    <a href="${g.createLink(controller: 'oidcLogin', action: 'index', params: [registrationId: provider.registrationId.encodeAsURL()])}">${provider.displayName.encodeAsHTML()}</a>
                </li>
            </g:each>
        </ul>
    </div>
</body>
</html>
