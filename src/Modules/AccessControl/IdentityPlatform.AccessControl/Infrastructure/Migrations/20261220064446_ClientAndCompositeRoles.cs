using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.AccessControl.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class ClientAndCompositeRoles : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_roles_TenantId_RealmId_Name",
                schema: "access_control",
                table: "roles");

            migrationBuilder.AddColumn<string>(
                name: "ClientId",
                schema: "access_control",
                table: "roles",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "role_composites",
                schema: "access_control",
                columns: table => new
                {
                    ParentRoleId = table.Column<Guid>(type: "uuid", nullable: false),
                    ChildRoleId = table.Column<Guid>(type: "uuid", nullable: false),
                    CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("PK_role_composites", x => new { x.ParentRoleId, x.ChildRoleId });
                    table.ForeignKey(
                        name: "FK_role_composites_roles_ChildRoleId",
                        column: x => x.ChildRoleId,
                        principalSchema: "access_control",
                        principalTable: "roles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "FK_role_composites_roles_ParentRoleId",
                        column: x => x.ParentRoleId,
                        principalSchema: "access_control",
                        principalTable: "roles",
                        principalColumn: "Id",
                        onDelete: ReferentialAction.Cascade);
                });

            migrationBuilder.CreateIndex(
                name: "IX_roles_TenantId_RealmId_ClientId_Name",
                schema: "access_control",
                table: "roles",
                columns: new[] { "TenantId", "RealmId", "ClientId", "Name" },
                unique: true)
                .Annotation("Npgsql:NullsDistinct", false);

            migrationBuilder.CreateIndex(
                name: "IX_role_composites_ChildRoleId",
                schema: "access_control",
                table: "role_composites",
                column: "ChildRoleId");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "role_composites",
                schema: "access_control");

            migrationBuilder.DropIndex(
                name: "IX_roles_TenantId_RealmId_ClientId_Name",
                schema: "access_control",
                table: "roles");

            migrationBuilder.DropColumn(
                name: "ClientId",
                schema: "access_control",
                table: "roles");

            migrationBuilder.CreateIndex(
                name: "IX_roles_TenantId_RealmId_Name",
                schema: "access_control",
                table: "roles",
                columns: new[] { "TenantId", "RealmId", "Name" },
                unique: true);
        }
    }
}
