using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.AccessControl.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AuthorizationServices : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "authz_permissions",
                schema: "access_control",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ResourceServer = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Description = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Resources = table.Column<List<Guid>>(type: "uuid[]", nullable: false),
                    ResourceType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Scopes = table.Column<List<string>>(type: "text[]", nullable: false),
                    Policies = table.Column<List<Guid>>(type: "uuid[]", nullable: false),
                    Strategy = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_authz_permissions", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "authz_policies",
                schema: "access_control",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ResourceServer = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Description = table.Column<string>(type: "character varying(500)", maxLength: 500, nullable: true),
                    Type = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Logic = table.Column<string>(type: "character varying(16)", maxLength: 16, nullable: false),
                    Definition = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_authz_policies", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "authz_resources",
                schema: "access_control",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ResourceServer = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Name = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    DisplayName = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: true),
                    Type = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: true),
                    Uris = table.Column<List<string>>(type: "text[]", nullable: false),
                    Scopes = table.Column<List<string>>(type: "text[]", nullable: false),
                    OwnerId = table.Column<Guid>(type: "uuid", nullable: true),
                    OwnerManagedAccess = table.Column<bool>(type: "boolean", nullable: false),
                    Attributes = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_authz_resources", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_authz_permissions_TenantId_RealmId_ResourceServer_Name",
                schema: "access_control",
                table: "authz_permissions",
                columns: new[] { "TenantId", "RealmId", "ResourceServer", "Name" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_authz_policies_TenantId_RealmId_ResourceServer_Name",
                schema: "access_control",
                table: "authz_policies",
                columns: new[] { "TenantId", "RealmId", "ResourceServer", "Name" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_authz_resources_TenantId_RealmId_OwnerId",
                schema: "access_control",
                table: "authz_resources",
                columns: new[] { "TenantId", "RealmId", "OwnerId" });

            migrationBuilder.CreateIndex(
                name: "IX_authz_resources_TenantId_RealmId_ResourceServer_OwnerId_Name",
                schema: "access_control",
                table: "authz_resources",
                columns: new[] { "TenantId", "RealmId", "ResourceServer", "OwnerId", "Name" },
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "authz_permissions",
                schema: "access_control");

            migrationBuilder.DropTable(
                name: "authz_policies",
                schema: "access_control");

            migrationBuilder.DropTable(
                name: "authz_resources",
                schema: "access_control");
        }
    }
}
