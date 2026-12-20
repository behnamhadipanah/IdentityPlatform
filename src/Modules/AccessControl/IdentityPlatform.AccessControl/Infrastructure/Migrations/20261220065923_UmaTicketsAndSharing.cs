using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.AccessControl.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class UmaTicketsAndSharing : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.CreateTable(
                name: "permission_tickets",
                schema: "access_control",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ResourceServer = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    TicketHash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    Permissions = table.Column<string>(type: "jsonb", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ExpiresAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    ConsumedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_permission_tickets", x => x.Id);
                });

            migrationBuilder.CreateTable(
                name: "resource_permission_grants",
                schema: "access_control",
                columns: table => new
                {
                    Id = table.Column<Guid>(type: "uuid", nullable: false),
                    ResourceServer = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    ResourceId = table.Column<Guid>(type: "uuid", nullable: false),
                    OwnerId = table.Column<Guid>(type: "uuid", nullable: false),
                    RequesterId = table.Column<Guid>(type: "uuid", nullable: false),
                    Scopes = table.Column<List<string>>(type: "text[]", nullable: false),
                    Granted = table.Column<bool>(type: "boolean", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false),
                    DecidedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: true),
                    TenantId = table.Column<Guid>(type: "uuid", nullable: false),
                    RealmId = table.Column<Guid>(type: "uuid", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_resource_permission_grants", x => x.Id);
                    table.ForeignKey(
                        name: "FK_resource_permission_grants_authz_resources_ResourceId",
                        column: x => x.ResourceId,
                        principalSchema: "access_control",
                        principalTable: "authz_resources",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_permission_tickets_ExpiresAt",
                schema: "access_control",
                table: "permission_tickets",
                column: "ExpiresAt");

            migrationBuilder.CreateIndex(
                name: "IX_permission_tickets_TicketHash",
                schema: "access_control",
                table: "permission_tickets",
                column: "TicketHash",
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_resource_permission_grants_ResourceId_RequesterId",
                schema: "access_control",
                table: "resource_permission_grants",
                columns: new[] { "ResourceId", "RequesterId" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "IX_resource_permission_grants_TenantId_RealmId_OwnerId",
                schema: "access_control",
                table: "resource_permission_grants",
                columns: new[] { "TenantId", "RealmId", "OwnerId" });

            migrationBuilder.CreateIndex(
                name: "IX_resource_permission_grants_TenantId_RealmId_RequesterId",
                schema: "access_control",
                table: "resource_permission_grants",
                columns: new[] { "TenantId", "RealmId", "RequesterId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "permission_tickets",
                schema: "access_control");

            migrationBuilder.DropTable(
                name: "resource_permission_grants",
                schema: "access_control");
        }
    }
}
