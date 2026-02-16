use actix_web::{get, web, App, HttpResponse, HttpServer, Responder};
use rate_limiter::{MethodScope, PolicySpec, RateLimiter, RouteRule};

#[get("/health")]
async fn health() -> impl Responder {
    HttpResponse::Ok().body("ok")
}

#[get("/v1/public/ping")]
async fn public_ping() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({ "message": "pong" }))
}

#[get("/v1/auth/login")]
async fn auth_login() -> impl Responder {
    HttpResponse::Ok().json(serde_json::json!({ "message": "login route" }))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let policies = vec![
        // Sensitive auth endpoints: lower throughput
        PolicySpec::new("auth", true, 5, 20),
        // Default app endpoints
        PolicySpec::new("default", false, 20, 100),
    ];

    let rules = vec![
        RouteRule::new("auth", vec!["/v1/auth/"], MethodScope::Any),
        RouteRule::new("default", vec!["/v1/"], MethodScope::Any),
    ];

    let limiter = RateLimiter::new(policies, rules);

    println!("rate_limiter example running on http://127.0.0.1:8081");
    println!("Try:");
    println!("  curl http://127.0.0.1:8081/health");
    println!("  curl http://127.0.0.1:8081/v1/public/ping");
    println!("  curl http://127.0.0.1:8081/v1/auth/login");

    HttpServer::new(move || {
        App::new()
            .wrap(limiter.middleware())
            .service(health)
            .service(public_ping)
            .service(auth_login)
            .default_service(web::route().to(|| async {
                HttpResponse::NotFound().json(serde_json::json!({ "error": "not_found" }))
            }))
    })
    .bind(("127.0.0.1", 8081))?
    .run()
    .await
}
