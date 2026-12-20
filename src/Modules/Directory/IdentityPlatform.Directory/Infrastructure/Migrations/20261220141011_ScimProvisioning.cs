using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Directory.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class ScimProvisioning : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ExternalId",
                schema: "directory",
                table: "users",
                type: "character varying(255)",
                maxLength: 255,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "ExternalId",
                schema: "directory",
                table: "groups",
                type: "character varying(255)",
                maxLength: 255,
                nullable: true);

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "UpdatedAt",
                schema: "directory",
                table: "groups",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTimeOffset(new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)));

            // Existing groups were last changed when they were created, as far as anyone knows.
            migrationBuilder.Sql("UPDATE directory.groups SET \"UpdatedAt\" = \"CreatedAt\";");

            migrationBuilder.CreateIndex(
                name: "IX_users_TenantId_RealmId_ExternalId",
                schema: "directory",
                table: "users",
                columns: new[] { "TenantId", "RealmId", "ExternalId" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_users_TenantId_RealmId_ExternalId",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "ExternalId",
                schema: "directory",
                table: "users");

            migrationBuilder.DropColumn(
                name: "ExternalId",
                schema: "directory",
                table: "groups");

            migrationBuilder.DropColumn(
                name: "UpdatedAt",
                schema: "directory",
                table: "groups");
        }
    }
}
