namespace IdentityPlatform.BuildingBlocks;

/// <summary>
/// Marks a migration that drops or renames a table, column or schema. Such a migration breaks the previous release, so
/// rolling back means restoring the database. Only ship one as the "contract" step after a release that stopped using
/// the old shape (see docs/operations/runbooks.md, Rollback). Unmarked destructive migrations fail the unit tests.
/// </summary>
[AttributeUsage(AttributeTargets.Class, Inherited = false)]
public sealed class DestructiveMigrationAttribute(string reason) : Attribute
{
    public string Reason { get; } = reason;
}
