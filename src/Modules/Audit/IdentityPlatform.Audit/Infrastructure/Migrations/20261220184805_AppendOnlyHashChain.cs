using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace IdentityPlatform.Audit.Infrastructure.Migrations
{
    /// <inheritdoc />
    public partial class AppendOnlyHashChain : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "Hash",
                schema: "audit",
                table: "audit_events",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "PreviousHash",
                schema: "audit",
                table: "audit_events",
                type: "character varying(64)",
                maxLength: 64,
                nullable: true);

            migrationBuilder.AddColumn<long>(
                name: "Sequence",
                schema: "audit",
                table: "audit_events",
                type: "bigint",
                nullable: false,
                defaultValue: 0L);

            // Events written before the chain get their place in order, but no hash.
            migrationBuilder.Sql("""
                UPDATE audit.audit_events AS e SET "Sequence" = n.seq
                FROM (SELECT "Id", row_number() OVER (ORDER BY "OccurredAt", "Id") AS seq FROM audit.audit_events) AS n
                WHERE e."Id" = n."Id";
                """);

            migrationBuilder.CreateIndex(
                name: "IX_audit_events_Sequence",
                schema: "audit",
                table: "audit_events",
                column: "Sequence",
                unique: true);

            // Append-only: rows can be inserted, never changed or removed, whatever the caller.
            migrationBuilder.Sql("""
                CREATE FUNCTION audit.refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'audit.audit_events is append-only: % refused', TG_OP USING ERRCODE = 'insufficient_privilege';
                END
                $$;
                CREATE TRIGGER audit_events_append_only BEFORE UPDATE OR DELETE ON audit.audit_events
                    FOR EACH ROW EXECUTE FUNCTION audit.refuse_change();
                CREATE TRIGGER audit_events_no_truncate BEFORE TRUNCATE ON audit.audit_events
                    FOR EACH STATEMENT EXECUTE FUNCTION audit.refuse_change();
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                DROP TRIGGER audit_events_no_truncate ON audit.audit_events;
                DROP TRIGGER audit_events_append_only ON audit.audit_events;
                DROP FUNCTION audit.refuse_change();
                """);

            migrationBuilder.DropIndex(
                name: "IX_audit_events_Sequence",
                schema: "audit",
                table: "audit_events");

            migrationBuilder.DropColumn(
                name: "Hash",
                schema: "audit",
                table: "audit_events");

            migrationBuilder.DropColumn(
                name: "PreviousHash",
                schema: "audit",
                table: "audit_events");

            migrationBuilder.DropColumn(
                name: "Sequence",
                schema: "audit",
                table: "audit_events");
        }
    }
}
