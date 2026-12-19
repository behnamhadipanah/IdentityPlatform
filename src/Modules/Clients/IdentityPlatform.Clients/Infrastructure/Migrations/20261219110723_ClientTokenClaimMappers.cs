using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Clients.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class ClientTokenClaimMappers : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<List<string>>(
                name: "UserAttributeClaims",
                schema: "clients",
                table: "clients",
                type: "text[]",
                nullable: false,
                defaultValueSql: "'{}'::text[]");

            migrationBuilder.AddColumn<string>(
                name: "UserIdClaim",
                schema: "clients",
                table: "clients",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "UserAttributeClaims",
                schema: "clients",
                table: "clients");

            migrationBuilder.DropColumn(
                name: "UserIdClaim",
                schema: "clients",
                table: "clients");
        }
    }
}
