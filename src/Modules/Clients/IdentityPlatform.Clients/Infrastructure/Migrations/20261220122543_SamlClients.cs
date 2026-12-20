using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Clients.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class SamlClients : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Protocol",
                schema: "clients",
                table: "clients",
                type: "character varying(20)",
                maxLength: 20,
                nullable: false,
                defaultValue: "openid-connect");

            migrationBuilder.AddColumn<string>(
                name: "Saml",
                schema: "clients",
                table: "clients",
                type: "jsonb",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "Protocol",
                schema: "clients",
                table: "clients");

            migrationBuilder.DropColumn(
                name: "Saml",
                schema: "clients",
                table: "clients");
        }
    }
}
