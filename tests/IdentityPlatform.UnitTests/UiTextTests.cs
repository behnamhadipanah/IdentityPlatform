using System.Text.RegularExpressions;
using IdentityPlatform.BuildingBlocks;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace IdentityPlatform.UnitTests;

public sealed class UiTextTests
{
    /// <summary>Calls whose text arguments people read. OAuth error descriptions are for developers and stay English.</summary>
    private static readonly HashSet<string> TextCalls = new(StringComparer.Ordinal)
    {
        "Validation", "NotFound", "Conflict", "Forbidden", "T", "Format", "MessageView", "LoginFormAsync", "SecondFactorFormAsync",
        "RegistrationForm", "ResetForm", "Notice", "ShowError", "SamlRequestError", "SamlPost", "PasskeyPromptFor",
    };

    [Fact]
    public void Every_message_has_a_persian_translation()
    {
        var used = SourceTexts();
        Assert.True(used.Count > 200, $"Only {used.Count} texts found; the scan is broken.");
        var missing = used.Where(t => !PersianText.Messages.ContainsKey(t)).Order(StringComparer.Ordinal).ToList();
        Assert.True(missing.Count == 0, "Add these to PersianText:\n" + string.Join("\n", missing));
    }

    [Fact]
    public void Translations_are_used_and_keep_their_placeholders()
    {
        Assert.Empty(PersianText.Messages.Keys.Except(SourceTexts()));
        foreach (var (english, persian) in PersianText.Messages)
        {
            Assert.Equal(Placeholders(english), Placeholders(persian));
        }
    }

    [Theory]
    [InlineData("fa", null, "fa")]
    [InlineData("de fa-IR en", null, "fa")]
    [InlineData("en", "fa", "en")]
    [InlineData(null, "en;q=0.5, fa-IR", "fa")]
    [InlineData("de", "fr, *;q=0.1", "en")]
    [InlineData(null, "fa;q=0, en;q=x;;", "en")]
    public void Language_comes_from_ui_locales_then_accept_language(string? uiLocales, string? acceptLanguage, string expected)
    {
        UiText.Use(uiLocales, acceptLanguage);
        Assert.Equal(expected, UiText.Language);
    }

    [Fact]
    public void Values_in_a_message_are_kept()
    {
        const string message = "Password must be at least 12 characters.";
        Assert.Equal(message, UiText.T(message));
        UiText.Use("fa");
        Assert.Equal("رمز عبور باید دست‌کم ۱۲ نویسه باشد.", UiText.T(message));
        Assert.Equal("ورود با \u2068Contoso\u2069 لغو شد یا کامل نشد.", UiText.T("Sign-in with Contoso was cancelled or did not finish."));
        Assert.Equal("رمز عبور (دست‌کم ۱۲ نویسه)", UiText.Format("Password (at least {0} characters)", 12));
        Assert.Equal("Not in the catalogue.", UiText.T("Not in the catalogue."));
        Assert.Null(UiText.T(null));
    }

    private static string Placeholders(string text) => string.Join(',', Regex.Matches(text, @"\{\d\}").Select(m => m.Value).Distinct().Order(StringComparer.Ordinal));

    private static HashSet<string> SourceTexts()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (!File.Exists(Path.Combine(root!.FullName, "IdentityPlatform.slnx")))
        {
            root = root.Parent;
        }

        var texts = new HashSet<string>(StringComparer.Ordinal);
        var files = System.IO.Directory.EnumerateFiles(Path.Combine(root.FullName, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains("Migrations", StringComparison.Ordinal) && !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}", StringComparison.Ordinal));
        foreach (var file in files)
        {
            foreach (var node in CSharpSyntaxTree.ParseText(File.ReadAllText(file)).GetRoot().DescendantNodes())
            {
                if (node is ParameterSyntax { Default.Value: LiteralExpressionSyntax { Token.Value: string and [>= 'A' and <= 'Z', ..] text } })
                {
                    texts.Add(text);
                    continue;
                }

                var (name, arguments) = node switch
                {
                    InvocationExpressionSyntax call => (call.Expression switch
                    {
                        MemberAccessExpressionSyntax member => member.Name.Identifier.Text,
                        IdentifierNameSyntax identifier => identifier.Identifier.Text,
                        _ => string.Empty,
                    }, call.ArgumentList),
                    ObjectCreationExpressionSyntax { Type: QualifiedNameSyntax type, ArgumentList: { } list } => (type.Right.Identifier.Text, list),
                    _ => (string.Empty, null),
                };
                // The federation and UMA protocol codes end up in the audit log and in OAuth errors.
                if (arguments is null || !TextCalls.Contains(name) || Regex.IsMatch(arguments.Arguments.FirstOrDefault()?.ToString() ?? string.Empty, "^(FederationErrors|UmaErrors)\\."))
                {
                    continue;
                }

                texts.UnionWith(arguments.Arguments.SelectMany(a => Texts(a.Expression)).Where(t => t.Contains(' ', StringComparison.Ordinal) || name is "T" or "Format"));
            }
        }

        return texts;
    }

    private static IEnumerable<string> Texts(ExpressionSyntax expression) => expression switch
    {
        LiteralExpressionSyntax literal when literal.IsKind(SyntaxKind.StringLiteralExpression) => [literal.Token.ValueText],
        InterpolatedStringExpressionSyntax text => [Template(text)],
        ConditionalExpressionSyntax choice => Texts(choice.WhenTrue).Concat(Texts(choice.WhenFalse)),
        SwitchExpressionSyntax choice => choice.Arms.SelectMany(a => Texts(a.Expression)),
        BinaryExpressionSyntax sum => Texts(sum.Left).Concat(Texts(sum.Right)),
        ParenthesizedExpressionSyntax inner => Texts(inner.Expression),
        _ => [],
    };

    private static string Template(InterpolatedStringExpressionSyntax text)
    {
        var index = 0;
        return string.Concat(text.Contents.Select(c => c is InterpolatedStringTextSyntax part ? part.TextToken.ValueText : $"{{{index++}}}"));
    }
}
