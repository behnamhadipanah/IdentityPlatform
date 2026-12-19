# ADR 0001: Start as a modular monolith with microservice boundaries

- Status: Proposed (needs approval per the Notion change-control rule)
- Date: 2026-12-19

## Context

The target architecture is microservices per bounded context. The Notion plan also says the MVP may run several
modules in one deployable as long as code and data boundaries hold, and warns against premature extraction.

## Decision

- One deployable (`IdentityPlatform.Api`) hosts eight modules: Tenancy, Clients, Directory, AccessControl,
  Sessions, Keys, Protocol, Audit.
- Each module has a `Contracts` assembly (interfaces + DTOs) and an implementation assembly with
  `Domain / Application / Infrastructure / Api` folders. A module may reference other modules' `Contracts` only.
- Each module owns a PostgreSQL schema, its own DbContext, migrations and migration history table. There are no
  foreign keys across schemas. `ConnectionStrings:<Module>` can point a module at its own database.
- Architecture tests fail the build if a module references another module's implementation, if contracts reference
  EF Core/Npgsql, or if domain types use EF Core or ASP.NET Core types.
- Calls between modules are in-process interface calls today. Extraction replaces a contract implementation with an
  HTTP/event client without touching callers.

## Consequences

- Fast to build and test now; one place to deploy.
- Cross-module calls are synchronous; there is no Outbox/RabbitMQ yet (backlog IP-009). Audit events are written
  directly by each module.
- Folder-level layering inside a module is enforced by tests, not by separate projects.
