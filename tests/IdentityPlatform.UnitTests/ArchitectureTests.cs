using System.Reflection;

namespace IdentityPlatform.UnitTests;

/// <summary>Enforces the module boundaries from the architecture documents.</summary>
public class ArchitectureTests
{
    private static readonly string[] ModuleNames = ["Audit", "Tenancy", "Keys", "Clients", "Directory", "AccessControl", "Sessions", "Protocol", "Events", "Federation"];

    private static Assembly Load(string name) => Assembly.Load($"IdentityPlatform.{name}");

    public static TheoryData<string> Modules => new(ModuleNames);

    /// <summary>Protocol is a host for standard endpoints and publishes no contracts.</summary>
    public static TheoryData<string> ModulesWithContracts => new(ModuleNames.Where(m => m != "Protocol"));

    [Theory]
    [MemberData(nameof(Modules))]
    public void Module_references_only_contracts_of_other_modules(string module)
    {
        var references = Load(module).GetReferencedAssemblies().Select(a => a.Name!).ToList();
        var forbidden = ModuleNames.Where(other => other != module).Select(other => $"IdentityPlatform.{other}");
        Assert.Empty(references.Intersect(forbidden));
    }

    [Theory]
    [MemberData(nameof(ModulesWithContracts))]
    public void Contracts_do_not_depend_on_infrastructure(string module)
    {
        var references = Assembly.Load($"IdentityPlatform.{module}.Contracts").GetReferencedAssemblies().Select(a => a.Name!).ToList();
        Assert.DoesNotContain(references, r => r.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal) || r.StartsWith("Npgsql", StringComparison.Ordinal));
    }

    [Theory]
    [MemberData(nameof(Modules))]
    public void Domain_types_do_not_use_ef_core_or_aspnetcore(string module)
    {
        var domainTypes = Load(module).GetTypes().Where(t => t.Namespace?.EndsWith(".Domain", StringComparison.Ordinal) == true);
        foreach (var type in domainTypes)
        {
            var usedTypes = type.GetProperties(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic).Select(p => p.PropertyType)
                .Concat(type.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic).Select(f => f.FieldType))
                .Concat(type.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.DeclaredOnly).SelectMany(m => m.GetParameters().Select(p => p.ParameterType).Append(m.ReturnType)))
                .Append(type.BaseType!)
                .Where(t => t is not null);
            foreach (var used in usedTypes)
            {
                var ns = used.Namespace ?? string.Empty;
                Assert.False(ns.StartsWith("Microsoft.EntityFrameworkCore", StringComparison.Ordinal) || ns.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal),
                    $"{type.FullName} uses {used.FullName}");
            }
        }
    }

    [Fact]
    public void Every_module_uses_its_own_schema()
    {
        var schemas = ModuleNames
            .Select(m => Load(m).GetTypes().Single(t => t.Name == $"{m}DbContext").GetField("Schema")!.GetValue(null))
            .ToList();
        Assert.Equal(schemas.Count, schemas.Distinct().Count());
    }
}
