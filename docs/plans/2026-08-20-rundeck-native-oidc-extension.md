# Extensão OIDC nativa do Rundeck OSS 6.1.0 - Plano de Implementação

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Implementar autenticação OIDC nativa, rica em funcionalidades e segura no Rundeck OSS 6.1.0, mantendo o código OIDC em um módulo isolado e limitando o patch no core a cinco pontos de composição.

**Architecture:** Criar o módulo Grails `grails-rundeck-oidc`, baseado no cliente OIDC do Spring Security 6.5.11. O módulo autentica, valida claims e converte grupos aprovados em `GrantedAuthority`; o fluxo existente `ContainerRoleSource -> SetUserInterceptor -> ACL` permanece intacto. A integração com o core é feature-gated, desabilitada por padrão e não altera banco, JAAS, pre-auth, API tokens ou autorização.

**Tech Stack:** Java 17, Groovy 4.0.32, Grails 7.1.4, Spring Boot 3.5.16, Spring Security 6.5.11 OAuth2 Client/JOSE, Spock 2.3, Testcontainers 1.21.4, Selenium, Keycloak 26.x, Gradle 8, OpenBao, Ansible, OCI/Cosign/CycloneDX.

---

## 1. Linha de base e decisões congeladas

- Base upstream: tag `v6.1.0`, commit `660dce23aca2697e16e4590c5d84e3f70c5a2632`.
- Branch local de análise: `adaptive/base-v6.1.0`.
- Versões confirmadas em `gradle.properties`: Grails 7.1.4, Spring Boot 3.5.16 e Spring Security 6.5.11.
- O Rundeck OSS não oferece SPI de autenticação. O módulo será compilado junto ao WAR, não instalado em `libext`.
- OIDC usa implementações padrão do Spring Security. Não implementar manualmente troca de código, JOSE, discovery, nonce ou PKCE.
- A identidade canônica é o par `(issuer, sub)`. Email e `preferred_username` são atributos de exibição, nunca chaves de identidade.
- Grupos do IdP são convertidos por mapa exato e allow-list. Nenhuma authority recebida é propagada automaticamente.
- OIDC autentica navegador. Tokens Keycloak não serão aceitos como tokens da API Rundeck.
- A extensão não cria migrations nem persiste tokens OAuth/OIDC no banco Rundeck.
- O modo nativo, pre-auth e JAAS são mutuamente exclusivos em produção. Configuração ambígua deve impedir o startup.
- Login local permanece apenas como break-glass controlado; não haverá fallback automático quando o IdP falhar.
- Primeiro alvo operacional: um provider Keycloak. O desenho suporta múltiplos providers sem código adicional.
- Sem alteração de listener, DNS, Ziti, Nginx ou runtime durante a implementação do código.

## 2. Arquitetura alvo

```text
Browser via Ziti
    |
    | GET /oidc/login[/<registrationId>]
    v
OidcLoginController
    |
    | /oauth2/authorization/<registrationId>
    v
OAuth2AuthorizationRequestRedirectFilter
    | state + nonce + PKCE S256 + redirect URI canônica
    v
Keycloak / IdP OIDC
    |
    | /login/oauth2/code/<registrationId>?code=...&state=...
    v
OAuth2LoginAuthenticationFilter
    |
    v
OidcAuthorizationCodeAuthenticationProvider
    | discovery, TLS, JWKS, JWS, iss, aud, azp, exp, nbf, nonce
    v
RundeckOidcUserService
    | valida sub, groups, acr/amr, limites e mapa exato
    v
DefaultOidcUser(mapped Rundeck authorities only)
    |
    v
ContainerRoleSource (existente)
    |
    v
SetUserInterceptor (existente) -> Subject/Group -> ACL existente
```

### Fronteira de atualização

Toda lógica nova fica em `grails-rundeck-oidc/`. O core só recebe:

| Arquivo upstream | Alteração permitida | Orçamento |
|---|---|---:|
| `settings.gradle` | incluir `grails-rundeck-oidc` | 1 linha |
| `rundeckapp/build.gradle` | adicionar `:grails-rundeck-oidc` em `coreGrailsPlugins` | 1 linha |
| `rundeckapp/grails-app/conf/application.groovy` | liberar rotas OIDC e mantê-las na filter chain | até 14 linhas |
| `rundeckapp/grails-app/conf/application.yml` | adicionar `/oidc` aos paths liberados pelos interceptors | 1 linha |
| `rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy` | selecionar OIDC como modo primário e chamar `OidcSecurityConfigurer` | até 20 linhas |

**Arquivos proibidos:** `SetUserInterceptor.groovy`, classes JAAS, classes pre-auth, `AuthToken`, `ApiService`, ACLs, migrations e modelos de dados.

O gate de CI deve falhar se o patch funcional modificar qualquer arquivo upstream fora da allow-list, exceto documentação, testes funcionais e workflows de distribuição.

`build.gradle` raiz recebe somente um adaptador de versionamento da release do fork, em commit de distribuição separado. Ele não faz parte do patch funcional OIDC e deve ser revisado isoladamente a cada rebase.

## 3. Funcionalidades planejadas

### 3.1 Obrigatórias para a primeira liberação

1. Authorization Code Flow com PKCE S256, `state` e `nonce`.
2. Discovery por `issuer-uri`, HTTPS obrigatório em produção.
3. Validação estrita de JWS, `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `nbf` e nonce.
4. Um algoritmo assimétrico fixo por provider e tipo de token, inicialmente `RS256`.
5. Um ou mais providers configuráveis, com seleção automática quando houver apenas um.
6. Principal determinístico derivado de `(issuer, sub)`, sem colisão entre providers.
7. Claim de grupos configurável, aceitando somente array de strings.
8. Mapeamento exato provider/group -> role Rundeck, com deduplicação e `deny by default`.
9. Requisitos opcionais de `acr`, `amr` e idade máxima da autenticação.
10. Nome e email disponíveis como atributos de sessão, sem persistência automática de perfil.
11. Preservação segura da URL originalmente solicitada, somente destinos locais.
12. Página de erro sanitizada com correlation ID.
13. Logout local e RP-initiated logout.
14. Invalidação back-channel por `sid` ou `sub` em instalação single-node.
15. Timeout ocioso, lifetime absoluto e limite de sessões concorrentes.
16. Eventos de auditoria, métricas Micrometer e health indicator do IdP.
17. Startup validation e endpoint de callback fechado para registrations desconhecidas.
18. Compatibilidade explícita com context path e reverse proxy confiável.
19. Break-glass local controlado por configuração existente e IaC.
20. Nenhuma alteração no comportamento de API tokens.

### 3.2 Não incluídas nesta versão

- OIDC bearer/resource server para `/api/**`.
- Dynamic client registration.
- Implicit, hybrid, password ou device flow.
- `offline_access` e persistência de refresh token.
- Sincronização periódica de grupos fora do login/logout.
- Associação automática entre contas de providers diferentes.
- Persistência JIT de perfil no banco Rundeck; exigiria novo contrato com a camada da aplicação.
- HA sem sticky session ou storage de sessão compartilhado.
- Front-channel logout por iframe; RP e back-channel cobrem o requisito atual.

## 4. Contrato de configuração

O módulo deve fornecer defaults seguros em `grails-rundeck-oidc/grails-app/conf/application.yml`:

```yaml
rundeck:
  security:
    oidc:
      enabled: false
      primaryAuthenticationMode: local_realm
      strictProduction: true
      canonicalBaseUrl: https://ops.snpsgroup.com
      requireMappedRole: true
      allowedClockSkewSeconds: 60
      authorizationRequestTtlSeconds: 300
      maximumOutstandingAuthorizationRequests: 4
      maximumAuthenticationAgeSeconds: 28800
      maxGroups: 64
      maxGroupLength: 128
      allowedRoles: [rundeck-operator, rundeck-admin]
      identityMappings: {}
      breakGlass:
        enabled: false
      audit:
        hmacKeyFile: /run/rundeck-secrets/oidc-audit-hmac-key
      session:
        idleTimeoutMinutes: 30
        absoluteTimeoutHours: 8
        maximumSessions: 1
      logout:
        rpInitiatedEnabled: true
        backChannelEnabled: false
        postLogoutRedirectUri: https://ops.snpsgroup.com/user/loggedout
        replayCacheTtlSeconds: 600
        replayCacheMaximumEntries: 10000
        maximumLogoutTokenAgeSeconds: 300
      network:
        allowedProviderHosts: [auth.snpsgroup.com]
      providers: {}
```

Exemplo externo, sem segredo no Git:

```yaml
rundeck:
  security:
    oidc:
      enabled: true
      primaryAuthenticationMode: native_oidc
      providers:
        keycloak:
          displayName: Keycloak
          issuerUri: https://auth.snpsgroup.com/realms/platform
          clientId: rundeck-ops
          clientAuthenticationMethod: client_secret_basic
          clientSecretFile: /run/rundeck-secrets/oidc-client-secret
          scopes: [openid, profile, email, groups]
          displayNameClaim: preferred_username
          emailClaim: email
          groupsClaim: groups
          idTokenJwsAlgorithm: RS256
          logoutTokenJwsAlgorithm: RS256
          requiredAcr: []
          requiredAmr: []
          roleMappings:
            /rundeck/operators: rundeck-operator
            /rundeck/admins: rundeck-admin

  sso:
    loginButton:
      enabled: true
      url: /oidc/login
      title: Entrar com SSO
  login:
    localLogin:
      enabled: false

server:
  servlet:
    session:
      cookie:
        secure: true
        http-only: true
        same-site: Lax
```

Regras de validação:

- `enabled=true` exige ao menos um provider habilitado.
- IDs de registration devem corresponder a `[a-z0-9][a-z0-9-]{0,31}`.
- `issuerUri`, redirect URI e logout URI devem ser HTTPS fora de teste.
- Todo endpoint descoberto usado pelo cliente deve ser HTTPS e pertencer a `network.allowedProviderHosts`; loopback e redes privadas só são permitidos no profile de teste.
- O secret deve vir de arquivo root-owned ou configuração externa; nunca de valor default.
- Arquivo de secret deve ser regular, não symlink, proprietário permitido e sem permissões para world.
- Mapa de roles não aceita entradas vazias, duplicadas, caracteres de controle ou roles não permitidas pela configuração.
- `groups` escalar, mapa, coleção mista, grande demais ou com strings longas demais resulta em negação.
- `requiredAmr` exige que todos os valores configurados estejam presentes; `requiredAcr`, quando não vazio, aceita uma correspondência exata dentre os valores configurados.
- OIDC + pre-auth ou OIDC + JAAS resulta em startup failure.
- Login local habilitado em produção gera warning de alta severidade; modo `strictProduction=true` transforma em startup failure, salvo `breakGlass.enabled=true`.
- `audit.hmacKeyFile` usa segredo diferente do client OIDC, proveniente do OpenBao, com política de rotação e dual-read temporário para continuidade de correlação durante a troca.

## 5. Estrutura do novo módulo

```text
grails-rundeck-oidc/
├── build.gradle
├── grails-app/
│   ├── conf/application.yml
│   ├── controllers/org/rundeck/oidc/OidcLoginController.groovy
│   ├── controllers/org/rundeck/oidc/OidcUrlMappings.groovy
│   ├── controllers/org/rundeck/oidc/OidcLoginPageInterceptor.groovy
│   └── views/oidcLogin/
│       ├── index.gsp
│       └── error.gsp
├── src/main/groovy/org/rundeck/oidc/
│   ├── RundeckOidcGrailsPlugin.groovy
│   ├── config/OidcConfiguration.groovy
│   ├── config/OidcProviderConfiguration.groovy
│   ├── config/OidcConfigurationValidator.groovy
│   ├── security/OidcSecurityConfigurer.groovy
│   ├── security/RundeckOidcUserService.groovy
│   ├── security/OidcRoleMapper.groovy
│   ├── security/RundeckOidcIdTokenValidator.groovy
│   ├── security/RundeckOidcAuthorizationRequestResolver.groovy
│   ├── security/BoundedOidcAuthorizationRequestRepository.groovy
│   ├── security/DiscardingOAuth2AuthorizedClientRepository.groovy
│   ├── security/OidcLocalAuthenticationBlockFilter.groovy
│   ├── security/OidcAuthenticationSuccessHandler.groovy
│   ├── security/OidcAuthenticationFailureHandler.groovy
│   ├── security/OidcLogoutSuccessHandler.groovy
│   ├── security/OidcBackChannelLogoutFilter.groovy
│   ├── session/OidcSessionIndex.groovy
│   ├── session/OidcLogoutReplayCache.groovy
│   ├── session/OidcAbsoluteSessionTimeoutFilter.groovy
│   ├── secrets/OidcClientSecretResolver.groovy
│   ├── audit/OidcAuditPublisher.groovy
│   ├── metrics/OidcMetrics.groovy
│   └── health/OidcHealthIndicator.groovy
└── src/test/groovy/org/rundeck/oidc/...
```

As classes devem usar `@CompileStatic` ou `@GrailsCompileStatic`, Groovydoc e construtores explícitos. Classes de protocolo devem delegar ao Spring Security; classes próprias limitam-se a configuração, políticas Rundeck, auditoria e composição.

## 6. Estratégia de branches e commits

```bash
git remote rename origin upstream
git remote set-url --push upstream DISABLED
git remote add origin git@github.com:SnpsGroup/rundeck-oidc.git
git config remote.pushDefault origin
git fetch upstream --tags --prune
git switch --detach v6.1.0
git switch -c adaptive/oidc/6.1.x
```

Até a URL pública do fork ser confirmada, não executar `remote rename`, `remote add`, commit ou push. O plano usa os seguintes commits independentes:

1. `build: scaffold isolated OIDC Grails module`
2. `feat: validate native OIDC configuration`
3. `feat: add strict OIDC login and role mapping`
4. `feat: add OIDC session and logout controls`
5. `feat: add OIDC audit metrics and health`
6. `test: add native OIDC unit and integration coverage`
7. `test: add Keycloak OIDC functional suite`
8. `ci: secure fork build and release pipeline`
9. `docs: document native OIDC operations and upgrade process`

Cada commit deve compilar e manter os testes relevantes verdes. Atualizações upstream serão feitas em branch nova a partir da nova tag e receberão `cherry-pick -x` dessa série; não usar merge contínuo de `upstream/main`.

Mapeamento portátil: Task 2 -> commit 1; Tasks 3-4 -> commit 2; Tasks 5-9 -> commit 3; Task 10 -> commit 4; Task 11 -> commit 5; Task 12 -> commit 6; Task 13 -> commit 7; Task 14 e adaptador de versão -> commit 8; Task 15 -> commit 9. O commit de custódia da Task 0 é permanente no fork e não entra na série de cherry-pick. Tasks 16-17 pertencem ao repositório IaC.

### Rastreabilidade entre repositórios

| Trabalho | Repositório/branch | Commit esperado | Evidência cruzada |
|---|---|---|---|
| Fork OIDC | `rundeck-oidc:adaptive/oidc/6.1.x` | série 1-9 acima | release registra SHA IaC compatível |
| Remoção/rotação de segredo | `Infra:<change-branch>` | `security: rotate Rundeck OIDC credential` | nunca registrar valor; anotar somente versão/data |
| Deploy/rollback | `Infra:<change-branch>` | `feat: deploy signed Rundeck OIDC fork` | fixa digest OCI/SHA pacote e SHA do fork |
| Canary/produção | evidência da change | sem commit adicional obrigatório | registra SHAs, digest, testes e rollback rehearsal |

Não agrupar mudanças dos dois repositórios no mesmo commit. A release do fork e o IaC devem apontar um para o outro por SHA/digest imutável.

## 7. Plano executável

### Task 0: Sanear credenciais e estabelecer custódia do fork

**Files:**
- Modify in IaC repository: `Infra/ansible-infra/playbooks/setup_rundeck_keycloak.yml`
- Modify in IaC repository: `Infra/ansible-infra/playbooks/setup_oauth2_proxy.yml`
- Create: `FORK.md`
- Create: `docs/fork/UPSTREAM_BASE.md`
- Create: `.github/CODEOWNERS`

**Step 1: confirmar que nenhum segredo será copiado para o fork**

Pesquisar somente nomes de propriedades, sem imprimir valores. Tratar qualquer credencial OIDC já versionada como comprometida.

**Step 2: rotacionar no Keycloak e gravar no OpenBao**

- Criar/rotacionar o client `rundeck-ops`.
- Armazenar o novo material em `secret/infra/rundeck`.
- Não reutilizar segredo histórico no rollback.
- Usar `no_log: true` nas tasks Ansible.

**Step 3: remover valores hardcoded dos playbooks**

Substituir por lookup OpenBao e adicionar teste estático que falhe quando `client_secret:` contiver literal.

**Step 4: configurar remotes após receber a URL do fork**

Executar os comandos da seção 6. Confirmar:

```bash
git remote -v
git rev-list -n 1 v6.1.0
git status --short
```

Expected: `upstream` read-only, `origin` no fork público, SHA base `660dce23...`, working tree somente com mudanças planejadas.

**Step 5: commit**

```bash
git add FORK.md docs/fork/UPSTREAM_BASE.md .github/CODEOWNERS
git commit -m "docs: establish fork custody and upstream baseline"
```

No repositório IaC, criar commit separado após testes: `security: rotate Rundeck OIDC credential references`.

### Task 1: Congelar testes de caracterização do core

**Files:**
- Test existing: `rundeckapp/src/test/groovy/org/rundeck/security/RundeckPreauthenticationRequestHeaderFilterTest.groovy`
- Test existing: `rundeckapp/src/test/groovy/rundeck/interceptors/SetUserInterceptorSpec.groovy`
- Test existing: `rundeckapp/src/test/groovy/rundeck/UtilityTagLibSpec.groovy`
- Create: `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/compat/OidcDisabledCompatibilitySpec.groovy`

**Step 1: executar baseline antes do código**

```bash
./gradlew --no-daemon :rundeckapp:test \
  --tests 'org.rundeck.security.RundeckPreauthenticationRequestHeaderFilterTest' \
  --tests 'rundeck.interceptors.SetUserInterceptorSpec' \
  --tests 'rundeck.UtilityTagLibSpec'
```

Expected: PASS. Registrar duração e SHA em `docs/fork/UPSTREAM_BASE.md`.

**Step 2: definir o contrato disabled-by-default**

O teste deve provar que, com `rundeck.security.oidc.enabled=false`:

- nenhum bean/filtro OIDC está ativo;
- form login, JAAS, pre-auth e API tokens mantêm o comportamento upstream;
- nenhuma nova rota autenticável muda o resultado das rotas existentes.

**Step 3: executar para confirmar falha inicial**

Expected: FAIL porque o módulo ainda não existe.

### Task 2: Criar o módulo Grails isolado

**Files:**
- Create: `grails-rundeck-oidc/build.gradle`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/RundeckOidcGrailsPlugin.groovy`
- Create: `grails-rundeck-oidc/grails-app/conf/application.yml`
- Modify: `settings.gradle`
- Modify: `rundeckapp/build.gradle`

**Step 1: escrever teste de carregamento do plugin**

Testar que o plugin carrega sem configuração e não registra autenticação quando desabilitado.

**Step 2: adicionar dependências BOM-managed no módulo**

```groovy
implementation platform("org.springframework.boot:spring-boot-dependencies:$springBootVersion")
implementation "org.springframework.security:spring-security-oauth2-client"
implementation "org.springframework.security:spring-security-oauth2-jose"
```

Não criar nova versão OAuth no `gradle.properties`; Spring Security já está fixado em 6.5.11.

**Step 3: incluir o módulo**

- `settings.gradle`: incluir `'grails-rundeck-oidc'`.
- `rundeckapp/build.gradle`: acrescentar `':grails-rundeck-oidc'` a `coreGrailsPlugins`.

**Step 4: compilar**

```bash
./gradlew --no-daemon :grails-rundeck-oidc:compileGroovy :rundeckapp:compileGroovy
```

Expected: PASS sem alteração funcional com OIDC desabilitado.

**Step 5: commit**

```bash
git add settings.gradle rundeckapp/build.gradle grails-rundeck-oidc
git commit -m "build: scaffold isolated OIDC Grails module"
```

### Task 3: Implementar configuração tipada e fail-fast

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/config/OidcConfiguration.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/config/OidcProviderConfiguration.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/config/OidcConfigurationValidator.groovy`
- Create: `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/config/OidcConfigurationValidatorSpec.groovy`

**Step 1: escrever testes data-driven de configuração inválida**

Cobrir: provider ausente, issuer HTTP, registration ID inválido, secret ausente, symlink, permissões inseguras, algoritmo simétrico, role mapping duplicado, claim vazio, limites inválidos, OIDC + pre-auth e OIDC + JAAS.

**Step 2: executar e confirmar FAIL**

```bash
./gradlew --no-daemon :grails-rundeck-oidc:test --tests '*OidcConfigurationValidatorSpec'
```

**Step 3: implementar binding e validação imutável**

Fazer parsing uma vez no startup. A configuração validada deve ser imutável e não expor `toString()` com segredo.

**Step 4: executar e confirmar PASS**

**Step 5: commit**

```bash
git add grails-rundeck-oidc
git commit -m "feat: validate native OIDC configuration"
```

### Task 4: Resolver secrets e construir ClientRegistration

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/secrets/OidcClientSecretResolver.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/OidcClientRegistrationFactory.groovy`
- Test: corresponding `*Spec.groovy` files.

**Step 1: testar leitura segura**

- arquivo válido root/rundeck e `0640` é aceito;
- symlink, diretório, arquivo world-readable, vazio ou grande demais é recusado;
- mensagem de erro nunca inclui conteúdo;
- leitura remove somente newline final, sem `trim()` arbitrário.

**Step 2: construir registrations por discovery**

Usar `ClientRegistrations.fromOidcIssuerLocation`, `AuthorizationGrantType.AUTHORIZATION_CODE`, `ClientAuthenticationMethod.CLIENT_SECRET_BASIC` e redirect `{baseUrl}/login/oauth2/code/{registrationId}`. Depois do discovery, validar scheme e host de authorization, token, JWKS, UserInfo e end-session contra a política configurada.

**Step 3: descartar access/refresh token após login**

Criar `DiscardingOAuth2AuthorizedClientRepository`, injetá-lo no `OAuth2LoginAuthenticationFilter` e tornar `saveAuthorizedClient` um no-op explícito. Não persistir authorized client no banco, filesystem ou sessão. Um teste de integração deve inspecionar a sessão e provar que não há access token, refresh token ou `OAuth2AuthorizedClient` após autenticação.

**Step 4: testar múltiplos providers e IDs desconhecidos**

Expected: somente providers habilitados aparecem; ID desconhecido é 404/deny, nunca open redirect.

### Task 5: Implementar autorização, PKCE e URI canônica

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/RundeckOidcAuthorizationRequestResolver.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/BoundedOidcAuthorizationRequestRepository.groovy`
- Create: `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/security/RundeckOidcAuthorizationRequestResolverSpec.groovy`
- Create: `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/security/BoundedOidcAuthorizationRequestRepositorySpec.groovy`

**Step 1: escrever testes para authorization request**

Provar `response_type=code`, PKCE S256, state, nonce, scopes mínimos, redirect exato, `max_age` e `acr_values`.

**Restrição de parâmetros de autorização:** a primeira liberação não aceita parâmetros arbitrários por provider. O resolver deriva exclusivamente `max_age` de `maximumAuthenticationAgeSeconds` e `acr_values` de `requiredAcr`, ambos já validados no startup. Qualquer outro parâmetro adicional exigirá extensão explícita do contrato tipado, validação allowlist e cobertura de teste; ele nunca será repassado diretamente da configuração para o IdP.

**Step 2: impedir host-header poisoning**

Gerar callback a partir de `grails.serverURL`/base URL canônica validada. Não confiar em `Host` ou `X-Forwarded-*` recebidos sem configuração explícita do proxy.

**Step 3: proteger saved request**

Aceitar somente caminho local dentro do context path. Rejeitar `//host`, esquema, backslash, CR/LF e URL encoded equivalente.

**Step 4: limitar transações**

O repository deve manter mapa indexado por state dentro da sessão, consumo atômico por state, TTL de cinco minutos, limite de quatro requests pendentes e eviction determinística com falha fechada. Injetar a mesma instância nos filtros de redirect e callback. Testar dois providers concorrentes, replay, expiry, saturação e tentativa de consumir state cruzado.

### Task 6: Implementar validação de ID token e autenticação forte

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/RundeckOidcIdTokenValidator.groovy`
- Create: `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/security/RundeckOidcIdTokenValidatorSpec.groovy`

**Step 1: configurar `OidcIdTokenDecoderFactory`**

Resolver um algoritmo exclusivamente da configuração validada, inicialmente `SignatureAlgorithm.RS256`. `OidcIdTokenDecoderFactory#setJwsAlgorithmResolver` retorna um único algoritmo por registration; não tratar a propriedade como lista. Rejeitar `none`, HS*, `jku` e `x5u` fornecidos pelo token.

**Step 2: compor validadores padrão e Rundeck**

Além do Spring, validar:

- client ID presente em `aud`;
- `azp` igual ao client ID quando necessário;
- `iat` não excessivamente futuro;
- `acr`/`amr` quando configurados;
- idade máxima da autenticação via `auth_time`;
- `sub` não vazio e dentro de limite.

**Step 3: testes negativos**

Wrong issuer/audience/azp, token expirado, `nbf` futuro, assinatura inválida, algoritmo errado, nonce ausente/repetido e rotação JWKS.

### Task 7: Implementar usuário OIDC e mapa seguro de roles

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/OidcRoleMapper.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/RundeckOidcUserService.groovy`
- Create: corresponding Spock specs.

**Step 1: testar claim de grupos hostil**

Cobrir escalar, objeto, array misto, duplicados, controle, delimitadores, case variants, prefixos, sufixos, mais de 64 grupos e strings maiores que 128 caracteres.

**Step 2: mapear apenas correspondência exata**

Não usar regex, glob, substring, case folding ou passagem direta. O resultado deve conter somente authorities Rundeck mapeadas.

**Step 3: remover authorities padrão**

`SCOPE_*`, `OIDC_USER`, `OAUTH2_USER`, realm roles, client roles e groups não mapeados nunca chegam ao principal final.

**Step 4: construir `DefaultOidcUser`**

Delegar inicialmente ao `OidcUserService`, aplicar políticas e devolver cópia com authorities mapeadas. O nome canônico será `oidc:<base64url(SHA-256(canonicalIssuer || 0x00 || sub))>`, com tamanho limitado. Associação a username local só poderá ocorrer por mapa administrativo exato `(registrationId, sub) -> localUsername`, validado quanto à unicidade no startup; nunca por email ou nome recebido.

**Step 5: negar usuário sem role**

Com `requireMappedRole=true`, falhar antes de criar sessão.

**Step 6: inventariar compatibilidade de identidade**

Antes de produção, inventariar ACLs com username, perfis existentes e ownership de API tokens. Definir mapa administrativo exato para identidades que precisem preservar username local. Falhar o startup em associação duplicada; não migrar automaticamente por email.

### Task 8: Integrar os filtros ao Rundeck com patch mínimo

**Files:**
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/OidcSecurityConfigurer.groovy`
- Create: `grails-rundeck-oidc/src/main/groovy/org/rundeck/oidc/security/OidcLocalAuthenticationBlockFilter.groovy`
- Modify: `rundeckapp/grails-app/conf/application.groovy`
- Modify: `rundeckapp/grails-app/conf/application.yml`
- Modify: `rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy`
- Test: `OidcSecurityConfigurerSpec.groovy` and `OidcDisabledCompatibilitySpec.groovy`.

**Step 1: criar os beans no plugin**

O `RundeckOidcGrailsPlugin.doWithSpring()` registra repositories, provider, filters, handlers, session index, auditoria e health somente quando habilitado.

**Step 2: adicionar rotas mínimas ao core**

Permitir somente:

```text
/oidc/login/**
/oidc/error
/oauth2/authorization/**
/login/oauth2/code/**
/oidc/backchannel-logout/**   (somente se habilitado)
```

As rotas de authorization e callback devem usar `JOINED_FILTERS`; não configurar `filters: none`. Adicionar `/oidc` a `rundeck.security.interceptor.allowed.paths` em `application.yml`, pois `SetUserInterceptor` libera paths por prefixo.

**Step 3: adicionar um único ponto de composição no BootStrap**

`OidcSecurityConfigurer` registra os filtros com ordem numérica explícita relativa a `LOGOUT_FILTER`, `FORM_LOGIN_FILTER`, `SESSION_MANAGEMENT_FILTER` e `EXCEPTION_TRANSLATION_FILTER`. Para cada filtro adicionado a `JOINED_FILTERS`, registrar também `FilterRegistrationBean(enabled=false)` para impedir execução duplicada pelo servlet container. Um integration test deve provar ordem e execução única.

O `BootStrap` deve selecionar um único modo primário: `native_oidc`, `proxy_preauth`, `jaas` ou `local_realm`. Em `native_oidc`, não adicionar `jaasAuthProvider`; adicionar `realmAuthProvider` somente quando `breakGlass.enabled=true`. Quando break-glass estiver desabilitado, omitir o realm provider e fazer `OidcLocalAuthenticationBlockFilter` negar `/j_security_check`. Ocultar o formulário não é controle de segurança.

O modo OIDC deve construir uma `CompositeSessionAuthenticationStrategy` própria com concurrent-session control, session fixation protection e registration no `SessionRegistry`, usando `oidc.session.maximumSessions`. Registrar sempre `ConcurrentSessionFilter` no modo OIDC. O teste de back-channel deve provar que a requisição seguinte é negada, não apenas que `SessionInformation.expired=true`.

Substituir o matcher wildcard do callback por `OrRequestMatcher` composto pelos paths exatos dos registrations habilitados. Registration desconhecida deve resultar em 404 antes do `OAuth2LoginAuthenticationFilter`, inclusive quando há state válido de outro provider.

**Step 4: executar regressões disabled e enabled**

```bash
./gradlew --no-daemon :grails-rundeck-oidc:test
./gradlew --no-daemon :rundeckapp:test \
  --tests 'org.rundeck.security.RundeckPreauthenticationRequestHeaderFilterTest' \
  --tests 'rundeck.interceptors.SetUserInterceptorSpec'
```

Expected: PASS nos dois modos.

Acrescentar testes em que credenciais locais válidas falham quando `native_oidc` está ativo e break-glass está desabilitado. Quando break-glass estiver habilitado, o endpoint deve permanecer restrito a uma policy Ziti/bastion específica, com rate limit e auditoria; não pode ficar disponível a todos os usuários Ziti comuns.

**Step 5: verificar orçamento de core**

```bash
git diff --name-only v6.1.0...HEAD
git diff --stat v6.1.0...HEAD
```

Falhar se código funcional tocar arquivo upstream fora da allow-list da seção 2.

### Task 9: Implementar UX de login e erros sem alterar GSP do core

**Files:**
- Create: `grails-rundeck-oidc/grails-app/controllers/org/rundeck/oidc/OidcLoginController.groovy`
- Create: `grails-rundeck-oidc/grails-app/controllers/org/rundeck/oidc/OidcUrlMappings.groovy`
- Create: `grails-rundeck-oidc/grails-app/controllers/org/rundeck/oidc/OidcLoginPageInterceptor.groovy`
- Create: `grails-rundeck-oidc/grails-app/views/oidcLogin/index.gsp`
- Create: `grails-rundeck-oidc/grails-app/views/oidcLogin/error.gsp`
- Create: controller/functional specs.

**Step 1: reutilizar o hook SSO existente**

Configurar o botão existente para `/oidc/login`. Com um provider, redirecionar imediatamente. Com mais de um, exibir lista ordenada por `displayName`.

`OidcUrlMappings` deve mapear explicitamente `/oidc/login/$registrationId?` para `OidcLoginController.index` e `/oidc/error` para `OidcLoginController.error`. `OidcLoginPageInterceptor` deve atuar somente em `user/login` e definir `showSSOButton=true` apenas quando OIDC estiver habilitado. Testar que, desabilitado, as rotas OIDC retornam 404 e o botão não aparece.

**Step 2: sanitizar erro**

Exibir somente mensagem genérica, reason code bounded e correlation ID. Nunca exibir claims, issuer recebido, code, state, token ou stack trace.

**Step 3: manter API sem redirect HTML**

Falhas sob `/api/**` continuam retornando JSON 401/403 e nunca iniciam OIDC automaticamente.

### Task 10: Implementar sessão e logout rico

**Files:**
- Create: `OidcAuthenticationSuccessHandler.groovy`
- Create: `OidcLogoutSuccessHandler.groovy`
- Create: `OidcBackChannelLogoutFilter.groovy`
- Create: `OidcSessionIndex.groovy`
- Create: `OidcLogoutReplayCache.groovy`
- Create: `OidcAbsoluteSessionTimeoutFilter.groovy`
- Create: corresponding specs.

**Step 1: sessão segura após login**

- aplicar `sessionAuthenticationStrategy` existente para rotação de ID;
- cookie host-only, Secure, HttpOnly, SameSite=Lax, Path conforme context path;
- timeout ocioso 30 min, absoluto 8 h, uma sessão por usuário por padrão.

**Step 2: RP-initiated logout**

Manter o GET `/user/logout` existente para não alterar `base.gsp` e o componente Vue do core. O handler deve invalidar sessão/cookie/security context e então redirecionar ao endpoint de logout descoberto/pinado com post-logout URI exata. Registrar explicitamente o risco herdado de logout-CSRF: um site externo pode encerrar a sessão do usuário, mas não obter acesso ou executar ação autenticada. Uma evolução para POST exige mudança separada no core/UI e não deve ser misturada ao patch OIDC.

**Step 3: back-channel logout**

Antes da implementação, executar spike para confirmar APIs públicas disponíveis no Spring Security 6.5.11. Como partes do back-channel são package-private, usar APIs públicas de `JwtDecoder`/JOSE e implementar somente a validação de protocolo necessária, sem criptografia própria. Validar signature, issuer, audience, `events`, `iat`, `jti`, `sid` ou `sub`. Rejeitar `iat` ausente, futuro ou mais antigo que `maximumLogoutTokenAgeSeconds`. `OidcLogoutReplayCache` deve inserir `jti` atomicamente antes de invalidar a sessão, ser bounded por TTL/quantidade e falhar fechado quando saturado.

**Step 4: documentar limitação single-node**

O índice é em memória. HA exige sticky session e, antes de ser suportado, storage compartilhado testado. Não introduzir Redis apenas para esta versão.

**Step 5: testes de revogação**

Logout local, RP logout, back-channel válido, token forjado, repetido, expirado e audiência errada. Quando back-channel estiver habilitado e entregue com sucesso, remoção de grupo + encerramento de sessão Keycloak deve retirar acesso em até cinco minutos.

### Task 11: Adicionar auditoria, métricas e health

**Files:**
- Create: `OidcAuditPublisher.groovy`
- Create: `OidcMetrics.groovy`
- Create: `OidcHealthIndicator.groovy`
- Create: corresponding specs.

**Step 1: eventos estruturados**

Eventos: login_started, login_succeeded, login_failed, role_mapping_denied, local_logout, rp_logout, backchannel_logout e session_expired.

Campos permitidos: timestamp, correlation ID, outcome, reason code, alias do provider, subject protegido por HMAC com chave operacional, roles mapeadas e HMAC do session ID. Nunca registrar segredo, code, token, cookie, state, nonce, verifier, claims completos ou grupos brutos.

**Step 2: métricas de baixa cardinalidade**

```text
rundeck.oidc.login{outcome,reason}
rundeck.oidc.mapping.denied{reason}
rundeck.oidc.logout{mode,outcome}
rundeck.oidc.jwks.refresh{outcome}
rundeck.oidc.token.exchange.latency
rundeck.oidc.active.sessions
```

Usuário, subject e grupo nunca são labels.

**Step 3: health**

Startup com configuração inválida falha. Indisponibilidade temporária do IdP após startup marca health OIDC como degraded e nega novos logins sem derrubar sessões válidas existentes. O indicator OIDC não participa de liveness/readiness, evitando restart loop ou retirada do Rundeck por falha exclusiva do IdP.

### Task 12: Testes unitários e de integração no módulo

**Files:**
- Modify: `grails-rundeck-oidc/build.gradle` to apply/configure JaCoCo for this module.
- Test: all `grails-rundeck-oidc/src/test/groovy/org/rundeck/oidc/**/*Spec.groovy`

**Step 1: atingir cobertura de políticas**

Configurar `jacocoTestCoverageVerification` no novo módulo com branch threshold de 90% e publicar o report como artefato de CI. Exigir testes nomeados para 100% das decisões de segurança enumeradas neste plano, sem cobertura artificial de wrappers triviais.

**Step 2: executar testes focados**

```bash
./gradlew --no-daemon :grails-rundeck-oidc:test
./gradlew --no-daemon :grails-rundeck-oidc:integrationTest
```

**Step 3: executar regressões de autenticação existentes**

```bash
./gradlew --no-daemon :rundeckapp:test \
  --tests 'org.rundeck.security.*' \
  --tests 'org.rundeck.web.infosec.*' \
  --tests 'rundeck.interceptors.SetUserInterceptorSpec' \
  --tests 'rundeck.UtilityTagLibSpec'
```

**Step 4: scan de logs de teste**

Falhar se fixtures de secret, authorization code, ID token ou access token aparecerem nos logs.

### Task 13: Criar suítes de protocolo e E2E com Keycloak efêmero

**Files:**
- Create: `functional-test/src/test/resources/docker/oidc/docker-compose.yml`
- Create: `functional-test/src/test/resources/docker/oidc/keycloak/realm-rundeck-test.json`
- Create: `functional-test/src/test/groovy/org/rundeck/util/annotations/OidcTest.groovy`
- Create: `functional-test/src/test/resources/spock-configs/IncludeOidcTestsConfig.groovy`
- Create: `functional-test/src/test/groovy/org/rundeck/tests/functional/selenium/login/OidcLoginSpec.groovy`
- Create: `grails-rundeck-oidc/src/integration-test/groovy/org/rundeck/oidc/protocol/OidcProtocolIntegrationSpec.groovy`
- Modify: `functional-test/build.gradle`

**Step 1: criar task `oidcTest` baseada no padrão `ldapTest`**

Usar Keycloak 26.x fixado por digest, realm sintético e volumes efêmeros. Nenhuma credencial de produção. A task deve depender da criação e carga da imagem OCI exata do Rundeck testado; não assumir que `rundeck/rundeck:SNAPSHOT` já existe.

**Step 2: cobrir jornadas reais no Keycloak E2E**

1. operador permitido;
2. administrador permitido;
3. usuário sem grupo negado;
4. múltiplos providers/clients;
5. context path `/rundeck`;
6. saved request local e open redirect negado;
7. logout local/RP/back-channel;
8. restart sem persistência de token;
9. API token Rundeck continua funcionando;
10. bearer Keycloak na API é rejeitado;
11. headers proxy forjados não alteram callback.

**Step 3: cobrir protocolo hostil em servidor programável**

Usar MockWebServer ou WireMock com chaves efêmeras geradas no teste para state/nonce/PKCE inválidos, issuer/audience/azp/algoritmo incorretos, token expirado/futuro, assinatura inválida, endpoint discovery envenenado, timeout/token exchange error, replay e rotação JWKS. Não depender de Keycloak para emitir tokens deliberadamente inválidos.

**Step 4: executar**

```bash
./gradlew --no-daemon :grails-rundeck-oidc:integrationTest
./gradlew --no-daemon :functional-test:oidcTest --info
```

Expected: PASS e teardown completo de container, rede e volumes.

### Task 14: Criar CI e supply chain do fork

**Files:**
- Create: `.github/workflows/ci.yml`
- Create: `.github/workflows/oidc-integration.yml`
- Modify: `.github/workflows/dependencyCheck.yml`
- Create/replace fork workflow: `.github/workflows/release-fork.yml`
- Create: `.github/workflows/upstream-watch.yml`
- Create: `gradle/verification-metadata.xml`
- Modify or retire: all existing `.github/workflows/*.yml` that use mutable Action references or conflict with fork releases.
- Modify as distribution-only adapter: `build.gradle`

**Step 1: CI de pull request**

- Java 17;
- `./gradlew --no-daemon :grails-rundeck-oidc:check`;
- `./gradlew --no-daemon :grails-rundeck-oidc:jacocoTestCoverageVerification`;
- `./gradlew --no-daemon check`;
- `:functional-test:oidcTest`;
- OWASP Dependency Check;
- Gitleaks;
- Trivy filesystem;
- validação de wrapper e verification metadata;
- gate de arquivos core permitidos.

**Step 2: endurecer workflows**

Pin por SHA todas as GitHub Actions, permissões mínimas, sem segredo em PR não confiável e sem `pull_request_target` executando código do fork.

**Step 3: build único promovido imutavelmente**

- submodule por gitlink, nunca `git submodule update --remote`;
- imagens base e Keycloak por digest;
- sem snapshot/dynamic version;
- build único por release, promoção por digest/checksum.

Não declarar reproducibilidade bit-a-bit nesta release. O upstream incorpora timestamps e não normaliza todos os archives. Reprodutibilidade só poderá ser declarada após `SOURCE_DATE_EPOCH`, normalização de archives/manifests e comparação de SHA-256 de dois builds limpos independentes.

**Step 4: artefatos**

- WAR e pacote Debian;
- imagem OCI;
- SHA-256 manifest;
- SBOM CycloneDX/SPDX;
- provenance;
- assinatura keyless Sigstore/Cosign.

Publicar OCI em `ghcr.io/snpsgroup/rundeck-oidc`; anexar WAR, Debian, checksums, SBOMs, provenance e bundles Sigstore à GitHub Release do fork.

**Step 5: tags**

Usar `adaptive-6.1.0-oidc.1`, sem prefixo `v`, para não acionar workflows upstream que tratam `v*` como release oficial. `release-fork.yml` deve disparar em `adaptive-*`, validar o regex `^adaptive-(\d+\.\d+\.\d+-oidc\.\d+)$` e passar o grupo capturado como `-PadaptiveReleaseVersion=6.1.0-oidc.1`.

O `build.gradle` raiz deve aceitar `adaptiveReleaseVersion` somente quando corresponder a `^\d+\.\d+\.\d+-oidc\.\d+$`, definir `resolvedVersion` exatamente com esse valor e marcar `isReleaseBuild=true`; valor inválido deve lançar `GradleException`. O workflow deve falhar se WAR, Debian ou labels OCI contiverem `SNAPSHOT` ou versão divergente.

### Task 15: Documentação operacional e compatibilidade

**Files:**
- Create: `docs/security/native-oidc-threat-model.md`
- Create: `docs/operations/native-oidc-configuration.md`
- Create: `docs/operations/native-oidc-runbook.md`
- Create: `docs/fork/UPGRADE.md`
- Modify: `README.md`
- Modify: `SECURITY.md`

**Step 1: documentar configuração sem segredos**

Incluir todos os campos, defaults, exemplos, validation errors e como usar OpenBao/secret file.

**Step 2: documentar incidentes**

Runbooks: IdP indisponível, JWKS rotation, role indevida, callback inválido, secret rotation, lockout, break-glass, rollback e invalidação de sessões.

**Step 3: declarar fork**

Identificar claramente como fork não oficial, preservar Apache-2.0/NOTICE e não usar marca/logo como identidade própria.

### Task 16: Preparar automação de implantação sem executar produção

**Files in IaC repository:**
- Create: `Infra/ansible-infra/roles/rundeck_oidc/`
- Create: `Infra/ansible-infra/playbooks/deploy_rundeck_oidc_fork.yml`
- Modify or retire: `Infra/ansible-infra/playbooks/setup_rundeck_keycloak.yml`
- Modify rollback baseline: `Infra/ansible-infra/playbooks/setup_oauth2_proxy.yml`
- Test: `Infra/ansible-infra/tests/test_rundeck_oidc_deployment.py`

**Step 1: implementar role idempotente**

- verificar assinatura/checksum antes de instalar;
- obter segredo do OpenBao com AppRole mínimo e `no_log`;
- obter separadamente o client secret e a chave HMAC de auditoria, com política/rotação independentes;
- escrever ambos em `/run/rundeck-secrets/` como tmpfs, `root:rundeck`, `0640`;
- configurar systemd sem segredo em argumento ou unit;
- mapear `primaryAuthenticationMode`, identity mappings administrativos, propriedades `rundeck.sso.loginButton.*`, `rundeck.login.localLogin.enabled` e toda a configuração OIDC;
- configurar `server.servlet.session.cookie.secure=true`, `http-only=true` e `same-site=Lax`;
- verificar atrás do proxy/context path que existe um único `Set-Cookie` para `JSESSIONID`, com scope correto;
- configurar OIDC inicialmente desabilitado;
- preservar pacote/digest anterior para rollback.

**Step 2: manter modo primário único e break-glass separado**

```yaml
primaryAuthenticationMode: native_oidc | proxy_preauth | jaas | local_realm
breakGlass:
  enabled: false
```

Tasks devem falhar quando mais de um modo primário estiver ativo. Break-glass não é modo primário: quando excepcionalmente habilitado junto ao OIDC, deve ter prazo, policy Ziti/bastion restrita, rate limit, auditoria e rotação de credencial após uso.

**Step 3: validar sem aplicar**

```bash
ansible-playbook playbooks/deploy_rundeck_oidc_fork.yml --syntax-check
ansible-playbook playbooks/deploy_rundeck_oidc_fork.yml --check --diff --limit ops01
python3 -m unittest tests/test_rundeck_oidc_deployment.py
```

### Task 17: Canary isolado e produção

**Impacto em produção:** alto no login administrativo, baixo no banco porque não há schema change. O servidor é single-node; haverá interrupção curta durante restart. Não chamar isso de zero downtime.

**Step 1: canary separado**

- alocar IP apenas pelo inventário canônico `Infra/docs/topology/ip-registry.yml`;
- client Keycloak separado;
- cópia isolada do PostgreSQL;
- execution mode passive;
- bloquear SSH/WinRM/execução de jobs;
- publicar somente para grupo Ziti de canary;
- instalar exatamente o digest/pacote assinado de produção;
- soak mínimo de 24 horas.

**Step 2: gates de canary**

- zero grant incorreto;
- zero bypass;
- sucesso OIDC >= 99%;
- P95 técnico de login < 3s, excluindo interação humana;
- restart limpo;
- nenhum job executado pelo canary;
- API tokens sem regressão;
- logout/revogação comprovados.

**Step 3: preflight de produção**

- snapshot Proxmox;
- backup PostgreSQL validado;
- backup `/etc/rundeck`, `/var/lib/rundeck` e systemd;
- pacote upstream anterior disponível;
- proxy/pre-auth endurecido preparado, mas inativo;
- break-glass testado via bastion e certificado SSH efêmero.

**Step 4: rollout controlado**

1. instalar fork com OIDC disabled;
2. reiniciar e testar local/API token;
3. habilitar OIDC e desabilitar pre-auth/local normal numa única mudança Ansible;
4. testar admin, operador e usuário negado;
5. executar um job inofensivo e idempotente;
6. validar logout e auditoria;
7. observar por 60 minutos e depois por um turno operacional.

**Step 5: rollback**

Triggers imediatos: role indevida, bypass, callback replay, falha OIDC >1% por 10 min, API token regressivo, scheduler/job anômalo, audit loss ou readiness >10 min.

Rollback:

1. desabilitar OIDC;
2. restaurar configuração proxy/pre-auth endurecida;
3. reiniciar `rundeckd`;
4. se necessário, reinstalar pacote/digest anterior;
5. não restaurar banco, pois o fork não altera schema;
6. invalidar sessões OIDC;
7. validar login, ACL, API token, scheduler, job controlado e bloqueio público/Ziti.

## 8. Matriz de aceitação

| ID | Critério bloqueante |
|---|---|
| AC-01 | OIDC disabled preserva comportamento upstream de login, pre-auth, JAAS, ACL e API token. |
| AC-02 | OIDC + pre-auth/JAAS ou produção com local login não autorizado falha no startup. |
| AC-03 | Redirect contém code flow, PKCE S256, state, nonce e URI canônica exata. |
| AC-04 | State, nonce e verifier ausentes, alterados, expirados ou repetidos não criam sessão. |
| AC-05 | Issuer, audience, azp, exp, nbf, iat, signature e algoritmo inválidos são negados. |
| AC-06 | Rotação JWKS válida funciona; unknown kid faz refresh limitado e falha fechado. |
| AC-07 | `(issuer, sub)` gera principal estável e sem colisão quando email/username muda ou dois providers usam o mesmo `sub`. |
| AC-08 | Claims de grupos malformados ou não mapeados não produzem authority. |
| AC-09 | `SCOPE_*`, `OIDC_USER` e roles arbitrárias nunca chegam ao Subject Rundeck. |
| AC-10 | Grupos exatos produzem somente as roles configuradas e ACLs separam operador/admin. |
| AC-11 | Session ID rotaciona; cookie e timeouts atendem à política. |
| AC-12 | Logout local, RP e back-channel invalidam a sessão; tokens falsos/replay não. |
| AC-13 | Bearer Keycloak na API é rejeitado; API token Rundeck continua igual. |
| AC-14 | Headers Host/Forwarded forjados não mudam callback/logout. |
| AC-15 | Código, token, secret, cookie, state e nonce não aparecem nos logs. |
| AC-16 | Somente endpoints OIDC previstos são anônimos; fuzzing dos demais é negado. |
| AC-17 | Usuário fora da policy Ziti não conecta; usuário Ziti sem grupo OIDC não entra. |
| AC-18 | Build, testes, scans, SBOM, assinatura e verificação do digest passam. |
| AC-19 | O patch funcional no core respeita a allow-list e o orçamento de linhas. |
| AC-20 | Upgrade e downgrade do pacote são testados sem alteração de schema. |

## 9. Gate final de verificação

Executar, nesta ordem:

```bash
./gradlew --no-daemon :grails-rundeck-oidc:test
./gradlew --no-daemon :grails-rundeck-oidc:integrationTest
./gradlew --no-daemon :grails-rundeck-oidc:jacocoTestCoverageVerification
./gradlew --no-daemon :rundeckapp:test
./gradlew --no-daemon :functional-test:oidcTest --info
./gradlew --no-daemon check
./gradlew --no-daemon dependencyCheckAggregate
./gradlew --no-daemon build -x check
git diff --check
git status --short
```

Depois:

- verificar SBOM e scans;
- verificar assinatura do pacote e digest OCI;
- revisar `git range-diff` contra a tag upstream;
- executar canary e rollback rehearsal;
- obter revisão de segurança antes da promoção.

Nenhuma etapa pode ser marcada como concluída apenas porque o código foi gerado. O build, os testes reais com Keycloak e a validação do artefato instalado são evidência obrigatória.

## 10. Estratégia de atualização do core

Para cada nova tag upstream:

```bash
git fetch upstream --tags --prune
git diff --name-status v6.1.0..<nova-tag> -- \
  settings.gradle \
  rundeckapp/build.gradle \
  rundeckapp/grails-app/conf/application.groovy \
  rundeckapp/grails-app/conf/application.yml \
  rundeckapp/grails-app/init/rundeckapp/BootStrap.groovy \
  build.gradle gradle.properties

git switch --detach <nova-tag>
git switch -c update/<nova-tag>-oidc.1
git cherry-pick -x <commits-da-serie-oidc>
git range-diff \
  v6.1.0..adaptive-6.1.0-oidc.1 \
  <nova-tag>..HEAD
```

Gates por atualização:

1. revisão manual dos cinco hotspots;
2. comparação de dependency tree e SBOM;
3. suíte completa OIDC e autenticação legada;
4. package upgrade/downgrade;
5. canary com cópia de banco;
6. tag nova assinada, nunca reescrita.

Se houver conflito em `BootStrap.groovy` ou `application.groovy`, não aceitar resolução automática. Revalidar ordem dos filtros, threat model e todos os testes negativos.

## 11. Estimativa e marcos

| Marco | Esforço estimado |
|---|---:|
| Fork, segurança e baseline | 1-2 dias |
| Módulo, configuração e client registration | 2-3 dias |
| Login, validação e role mapping | 4-5 dias |
| Sessão, RP/back-channel logout | 3-4 dias |
| Auditoria, métricas e health | 1-2 dias |
| Testes unitários/integrados | 2-3 dias |
| Keycloak E2E e testes negativos | 3-4 dias |
| CI, SBOM, assinatura e packaging | 2-3 dias |
| Ansible, canary, rollback e documentação | 2-3 dias |
| **Total** | **20-29 dias de engenharia** |
| **Calendário com revisão e soak** | **4-6 semanas** |

Atualização de patch/minor sem conflito: 1-2 dias. Atualização com mudança em Grails/Spring Security ou cadeia de filtros: 3-5 dias mais canary.

## 12. Definition of Done

- Todas as Tasks 0-17 concluídas ou explicitamente replanejadas.
- AC-01 a AC-20 aprovados com evidência anexada à release.
- Nenhum segredo no Git, logs, artefatos ou argumentos de processo.
- Core delta dentro da allow-list e sem migrations.
- Suíte Keycloak real verde, inclusive testes negativos e logout.
- Artefatos de build único promovidos por digest/checksum, assinados, com SBOM e provenance.
- Deploy e rollback Ansible idempotentes e ensaiados.
- Canary de 24 horas aprovado.
- Documentação de configuração, segurança, operação e atualização publicada.
- Tag interna imutável criada somente após revisão de segurança.

## GSTACK REVIEW REPORT

| Review | Status | Resultado |
|---|---|---|
| CEO/scope | NOT RUN | Escopo definido pelo usuário: extensão OIDC rica. |
| Design | N/A | Não há alteração visual além de login/error pages. |
| Engineering | APPLIED | Isolamento em módulo e orçamento de cinco arquivos no core. |
| DevEx | NOT RUN | Deve ser executado após o primeiro spike configurável. |
| Security | APPLIED | Threat model, controles, testes negativos e rollback incorporados. |
