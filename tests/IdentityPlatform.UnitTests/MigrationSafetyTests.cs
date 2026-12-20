using System.Reflection;
using IdentityPlatform.BuildingBlocks;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;

namespace IdentityPlatform.UnitTests;

/// <summary>
/// Rollback safety: a release can be rolled back to the previous image only if its migrations keep the old schema
/// working (expand/contract). Dropping or renaming needs an explicit <see cref="DestructiveMigrationAttribute"/>.
/// </summary>
public sealed class MigrationSafetyTests
{
    private static readonly string[] ModuleNames = ["Audit", "Tenancy", "Keys", "Clients", "Directory", "AccessControl", "Sessions", "Protocol", "Events", "Federation"];

    public static TheoryData<string> Modules => new(ModuleNames);

    [Theory]
    [MemberData(nameof(Modules))]
    public void Migrations_only_expand_the_schema_unless_marked_destructive(string module)
    {
        var migrations = Assembly.Load($"IdentityPlatform.{module}").GetTypes()
            .Where(t => t.IsSubclassOf(typeof(Migration)) && !t.IsAbstract)
            .ToList();
        Assert.NotEmpty(migrations);

        var offending = new List<string>();
        foreach (var type in migrations.Where(t => t.GetCustomAttribute<DestructiveMigrationAttribute>() is null))
        {
            var migration = (Migration)Activator.CreateInstance(type)!;
            offending.AddRange(migration.UpOperations
                .Where(op => op is DropTableOperation or DropColumnOperation or RenameTableOperation or RenameColumnOperation or DropSchemaOperation)
                .Select(op => $"{type.Name}: {op.GetType().Name}"));
        }

        Assert.Empty(offending);
    }
}
