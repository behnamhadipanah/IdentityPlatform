using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Protocol.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class SamlRequestReplays : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "saml_request_replays",
                schema: "protocol",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    RequestHash = table.Column<byte[]>(type: "bytea", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_saml_request_replays", x => x.Id);
                });

            migrationBuilder.CreateIndex(
                name: "IX_saml_request_replays_ExpiresAt",
                schema: "protocol",
                table: "saml_request_replays",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_saml_request_replays_TenantId_RealmId_RequestHash",
                schema: "protocol",
                table: "saml_request_replays",
                columns: new[] { "TenantId", "RealmId", "RequestHash" },
                unique: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "saml_request_replays",
                schema: "protocol");
        }
    }
}
