using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Federation.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class FederationInitial : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.EnsureSchema(
                name: "federation");

            migrationBuilder.CreateTable(
                name: "federated_identities",
                schema: "federation",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false),
                    UserId = table.Column<Guid>(type: "uuid", nullable: false),
                    Alias = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    Subject = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    Username = table.Column<string>(type: "character varying(254)", maxLength: 254, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_federated_identities", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "identity_providers",
                schema: "federation",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false),
                    Alias = table.Column<string>(type: "character varying(50)", maxLength: 50, nullable: false),
                    DisplayName = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    Type = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    Enabled = table.Column<bool>(type: "boolean", nullable: false),
                    HideOnLogin = table.Column<bool>(type: "boolean", nullable: false),
                    TrustEmail = table.Column<bool>(type: "boolean", nullable: false),
                    SyncMode = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    DisplayOrder = table.Column<int>(type: "integer", nullable: false),
                    Oidc = table.Column<string>(type: "jsonb", nullable: false),
                    ProtectedClientSecret = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: true),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    UpdatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_identity_providers", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_federated_identities_TenantId_RealmId_Alias_Subject",
                schema: "federation",
                table: "federated_identities",
                columns: new[] { "TenantId", "RealmId", "Alias", "Subject" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_federated_identities_TenantId_RealmId_UserId_Alias",
                schema: "federation",
                table: "federated_identities",
                columns: new[] { "TenantId", "RealmId", "UserId", "Alias" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_identity_providers_TenantId_RealmId_Alias",
                schema: "federation",
                table: "identity_providers",
                columns: new[] { "TenantId", "RealmId", "Alias" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "federated_identities",
                schema: "federation");

            migrationBuilder.DropTable(
                name: "identity_providers",
                schema: "federation");
        }
    }
}
