# rate_limiter

Librería reusable de rate limiting para `actix-web`.

Incluye dos enfoques:

1. **Adaptive limiter (`RateLimiter`)**
   Aplica políticas por ruta con niveles de penalización, lockout progresivo y headers de observabilidad.
2. **Global limiter (`global`)**
   Aplica una cuota única por IP para todo el scope donde se monte el middleware.

## Capacidades

- Políticas por prefijo de ruta (`RouteRule`) y método (`MethodScope`)
- Perfiles por política (`PolicySpec`) con sensibilidad opcional
- Bucket de identidad por IP + fingerprint de credencial (`X-Api-Key`, `Authorization`, `X-Device-Id`)
- Protección hard-limit adicional
- Headers estándar en respuestas rate-limited

## Unidades (importante)

`PolicySpec::new(key, sensitive, base_rps, base_burst)` usa **requests por segundo (RPS)**, NO milisegundos.

Internamente convierte `base_rps` a intervalo mínimo:

```text
interval_ms = ceil(1000 / base_rps)
```

Ejemplos:

- `PolicySpec::new("auth", true, 6, 36)` => `6 rps` (~`167ms` entre requests), burst `36`
- `PolicySpec::new("mcp_write", false, 120, 360)` => `120 rps` (~`9ms` entre requests), burst `360`

Si quieres configurar directamente por tiempo, usa:

- `PolicySpec::from_interval_ms(...)`
- `PolicySpec::from_interval_secs(...)`

## Instalación

### Opción A: crates.io (recomendada cuando publiques)

```toml
[dependencies]
rate_limiter = "0.1"
```

### Opción B: dependencia Git

```toml
[dependencies]
rate_limiter = { git = "https://github.com/tu-org/rate_limiter" }
```

### Opción C: dependencia local (monorepo)

```toml
[dependencies]
rate_limiter = { path = "../rate_limiter" }
```

## Uso rápido: Adaptive limiter

```rust
use actix_web::{App, HttpServer};
use rate_limiter::{MethodScope, PolicySpec, RateLimiter, RouteRule};

let policies = vec![
    PolicySpec::new("auth", true, 5, 30),
    PolicySpec::new("default", false, 20, 100),
];

let rules = vec![
    RouteRule::new("auth", vec!["/v1/auth/"], MethodScope::Any),
    RouteRule::new("default", vec!["/v1/"], MethodScope::Any),
];

let limiter = RateLimiter::new(policies, rules);

HttpServer::new(move || {
    App::new()
        .wrap(limiter.middleware())
        // .configure(api::config)
});
```

## Uso rápido: Global limiter

```rust
use actix_web::App;
use rate_limiter::{global, GlobalIpStrategy};

let app = App::new()
    .wrap(global(1, 20, GlobalIpStrategy::RealIp));
// 1 request/seg promedio, burst 20
```

## ¿Cuándo usar cada uno?

- Usa **`RateLimiter`** cuando necesites reglas por endpoint (ej: `/auth` más estricto que `/public`).
- Usa **`global(...)`** para un límite perimetral simple por IP.
- Puedes combinar ambos: global afuera + adaptive por dominio.

## Headers que agrega

Cuando hay limitación o control activo, puede incluir:

- `x-ratelimit-level`
- `x-ratelimit-policy`
- `x-ratelimit-after`
- `Retry-After`

## Respuesta cuando bloquea

Devuelve `429 Too Many Requests` con payload JSON:

```json
{
  "error": "rate_limit_exceeded",
  "message": "Too many requests. Please retry later.",
  "retry_after_seconds": 3
}
```

## API pública

- `RateLimiter`
- `PolicySpec`
- `RouteRule`
- `MethodScope`
- `global`
- `GlobalIpStrategy`

## Ejecutar ejemplo

```bash
cargo run --example actix_basic
```

Servidor de prueba: `http://127.0.0.1:8081`

## Notas

- La librería es **agnóstica de dominio**: no trae rutas hardcodeadas de negocio.
- El mapeo ruta->política lo define cada aplicación.
- Diseñada para Rust **edition 2024**.
