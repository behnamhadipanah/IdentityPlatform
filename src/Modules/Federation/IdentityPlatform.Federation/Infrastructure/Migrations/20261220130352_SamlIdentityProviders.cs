using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Federation.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class SamlIdentityProviders : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Saml",
                schema: "federation",
                table: "identity_providers",
                type: "jsonb",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "saml_assertion_replays",
                schema: "federation",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false),
                    AssertionHash = table.Column<byte[]>(type: "bytea", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_saml_assertion_replays", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_saml_assertion_replays_ExpiresAt",
                schema: "federation",
                table: "saml_assertion_replays",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_saml_assertion_replays_TenantId_RealmId_AssertionHash",
                schema: "federation",
                table: "saml_assertion_replays",
                columns: new[] { "TenantId", "RealmId", "AssertionHash" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "saml_assertion_replays",
                schema: "federation");

            migrationBuilder.DropColumn(
                name: "Saml",
                schema: "federation",
                table: "identity_providers");
        }
    }
}
