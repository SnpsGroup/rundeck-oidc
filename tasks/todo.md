# Task: plano da extensão OIDC nativa

- [x] Confirmar baseline Rundeck OSS 6.1.0 e versões do framework.
- [x] Mapear pontos de composição de autenticação e autorização.
- [x] Definir arquitetura isolada com orçamento mínimo no core.
- [x] Definir funcionalidades OIDC, controles e critérios de aceitação.
- [x] Definir implementação, testes, CI, release, canary e rollback.
- [x] Salvar o plano em `docs/plans/2026-08-20-rundeck-native-oidc-extension.md`.

## Review

- O plano mantém a lógica nova em `grails-rundeck-oidc`.
- O patch funcional no core fica limitado a `settings.gradle`, `rundeckapp/build.gradle`, `application.groovy`, `application.yml` e `BootStrap.groovy`.
- JAAS, pre-auth, API tokens, ACLs, banco e `SetUserInterceptor` permanecem inalterados.
- A implementação iniciou com o módulo isolado; build e testes adicionais serão executados durante a execução do plano.

## Execução

- [x] Criar o fork `SnpsGroup/rundeck-oidc` e configurar `upstream` somente para fetch.
- [x] Criar a branch `adaptive/oidc/6.1.x` a partir de `v6.1.0`.
- [x] Executar a linha de base de autenticação com Java 17.
- [x] Migrar os registries npm de UI para o ProGet.
- [x] Criar o módulo `grails-rundeck-oidc` desabilitado por padrão, com teste de caracterização.
- [x] Implementar e verificar a configuração OIDC tipada e fail-fast.
- [ ] Implementar fluxos OIDC, sessões, logout, observabilidade, testes Keycloak e CI conforme o plano.

## Review de execução

- Em 2026-08-20, o fork foi criado e renomeado para `SnpsGroup/rundeck-oidc`; não foram copiados segredos.
- O remoto `upstream` tem push desabilitado; `origin` aponta exclusivamente ao fork.
- O scaffold OIDC foi compilado com o `rundeckapp`; seu teste de opt-in explícito passou.
- O baseline completo de `rundeckapp:test` passou em 16m11s, incluindo os três testes de autenticação caracterizados.
- Os lockfiles do UI Trellis (2.030 URLs) e do package manager legado (773 URLs) foram migrados para o ProGet, sem alterar versões ou integridades. Ambos instalaram e compilaram pelo feed interno.
- Os scripts `build:app:win32` e `build:library:win32` do UI Trellis passaram a usar sintaxe de `cmd.exe`; antes, ambos declaravam Windows mas usavam atribuição de variável POSIX.
- A configuração OIDC é ligada apenas quando o feature gate está ativo e rejeita no startup providers inseguros, modos conflitantes, algoritmos simétricos, endpoints não HTTPS, limites inválidos e arquivos de secret inseguros. Nenhum valor de secret é carregado ou persistido nesta etapa.
- O resolver de secrets, registrations discovered e repositório descartável de authorized clients foram implementados e testados. Tokens OAuth2 não serão mantidos pelo módulo; a injeção do repositório no filtro ocorrerá junto ao `OidcSecurityConfigurer` da Task 8.
- Em 2026-08-21, foi decidido que a authorization request aceita somente `max_age` derivado de `maximumAuthenticationAgeSeconds` e `acr_values` derivado de `requiredAcr`; não há passagem direta de parâmetros arbitrários por provider.
- A Task 5 foi implementada em 2026-08-21: resolver de authorization request (Authorization Code + PKCE S256, state/nonce aleatórios de 256 bits, callback exclusivamente pela base URL canônica, registration desconhecida resolve para null/404), repositório de state limitado (TTL, limite de pendentes, consumo atômico, falha fechada em replay/expiração/state cruzado, evicção determinística) e sanitizador de saved request local (rejeita esquema, `//host`, backslash, CR/LF, dot-segments e variantes URL-encoded). Nota de API: no Spring Security 6.5.11 o nonce vai em attributes (`OidcParameterNames.NONCE`) e additionalParameters; o Builder não expõe `nonce()`.
- A Task 6 (validador de ID token) foi implementada em 2026-08-21: política Rundeck sobre o `Jwt` decodificado — cabeçalho `alg` igual ao configurado (RS256), rejeição de `jku`/`x5u` fornecidos pelo token, issuer por comparação de string do claim (evitando `JwtClaimAccessor.getIssuer()` que converte para URL), `aud` contendo o client id, `azp` quando presente igual ao client id, `sub` não vazio e limitado a 255, `exp`/`nbf`/`iat` com skew configurado, `auth_time` obrigatória e limitada quando há idade máxima, `acr` exata do conjunto requerido e `amr` com semântica any-of. Nota de API: `JwtClaimAccessor.getIssuer()` retorna `java.net.URL`; usar `getClaimAsString(JwtClaimNames.ISS)`.
- A Task 7 (usuário e mapeamento de roles) foi implementada em 2026-08-21: `OidcRoleMapper` com correspondência exata grupo->role, deduplicação, allowlist dupla, negação de claims estruturalmente hostis (escalar, objeto, elemento não-string, controle, delimitadores `,` `;` `=`, nome vazio, contagem/acima dos limites) com reason codes limitados; `RundeckOidcUserService` delega ao `OidcUserService`, remove authorities padrão (`SCOPE_*`/`OIDC_USER`/`OAUTH2_USER`), nega antes de criar sessão (sem role quando exigido, claim hostil, subject/issuer ausente, registration desconhecida) e produz principal com nome canônico `oidc:<base64url(SHA-256(issuer||0x00||sub))>`. Nota de API: `OidcUserRequest` exige `OidcIdToken` no construtor.
- A Task 8 (integração dos filtros ao Rundeck) foi implementada em 2026-08-21: o `doWithSpring` do plugin registra repositories, provider OIDC, filtros e handlers somente quando habilitado, e cada filtro recebe um `FilterRegistrationBean(enabled=false)` contra execução duplicada pelo servlet container. `OidcSecurityConfigurer` é o único ponto de composição no BootStrap: registra `concurrentSessionFilter` (com dedup contra `enforceMaxSessions`, pois `SpringSecurityUtils.setApplication` limpa `configuredOrderedFilters`), block filter em `LOGOUT_FILTER-1` quando break-glass desabilitado, redirect em `OAUTH2_AUTHORIZATION_REQUEST_FILTER` e login em `OAUTH2_LOGIN_FILTER`; adiciona `OidcAuthorizationCodeAuthenticationProvider` ao `ProviderManager`; o callback usa `OrRequestMatcher` com paths exatos dos registrations habilitados e a estratégia de sessão compõe controle concorrente (`oidc.session.maximumSessions`, com evicção da mais antiga) + fixação + registro no `SessionRegistry` compartilhado. O patch do core ficou em 15 linhas no `BootStrap`, 13 no `application.groovy` (rotas `/oidc` e `/oauth2` com `JOINED_FILTERS`, nunca `none`) e 1 no `application.yml` (`/oidc` nos allowed paths do interceptor). Bug latente corrigido: o `doWithSpring` usava `application.config` (inexistente na API `Plugin`) e falharia em qualquer startup; agora usa `config`. Nota de API: em Spring Security 6.5.11 o matcher do filtro de login é definido via `setRequiresAuthenticationRequestMatcher` e o registrationId vem do atributo `registration_id` do authorization request em sessão, não da URI do callback. Verificação: `:grails-rundeck-oidc:test` com 145 testes/0 falhas; `:rundeckapp:compileGroovy` OK; regressões `RundeckPreauthenticationRequestHeaderFilterTest` (4) e `SetUserInterceptorSpec` (35) verdes; `git diff v6.1.0...HEAD` confinado à allow-list.
