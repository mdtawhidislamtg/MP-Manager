package io.github.abdurazaaqmohammed.ui.editor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class CodeFormatterTest {

    @Test
    public void testFormatJson() throws Exception {
        String compactJson = "{\"sites\":[{\"key\":\"test\",\"type\":3,\"api\":\"./api\"}],\"count\":1}";
        String formatted = CodeFormatter.format(compactJson, "config.json", "source.json");
        assertTrue("Formatted JSON should contain newlines", formatted.contains("\n"));
        assertTrue("Formatted JSON should be indented", formatted.contains("  \"sites\": ["));
        assertTrue("Formatted JSON should preserve values", formatted.contains("\"key\": \"test\""));
        assertTrue("Formatted JSON should preserve numbers", formatted.contains("\"type\": 3"));

        String formatted4Spaces = CodeFormatter.format(compactJson, "config.json", "source.json", "    ");
        assertTrue("Formatted JSON with 4 spaces should be indented with 4 spaces", formatted4Spaces.contains("    \"sites\": ["));
    }

    @Test
    public void testCompressJson() throws Exception {
        String indentedJson = "{\n  \"sites\": [\n    {\n      \"key\": \"test\",\n      \"type\": 3\n    }\n  ]\n}";
        String compressed = CodeFormatter.compress(indentedJson, "config.json", "source.json");
        assertFalse("Compressed JSON should not contain newlines", compressed.contains("\n"));
        assertEquals("{\"sites\":[{\"key\":\"test\",\"type\":3}]}", compressed);
    }

    @Test
    public void testFormatXml() throws Exception {
        String compactXml = "<manifest package=\"com.test\"><application android:name=\".App\"><activity/></application></manifest>";
        String formatted = CodeFormatter.format(compactXml, "AndroidManifest.xml", "text.xml");
        assertTrue("Formatted XML should contain newlines", formatted.contains("\n"));
        assertTrue("Formatted XML should be indented", formatted.contains("  <application"));
    }

    @Test
    public void testCompressXml() throws Exception {
        String indentedXml = "<manifest package=\"com.test\">\n  <application android:name=\".App\">\n    <activity />\n  </application>\n</manifest>";
        String compressed = CodeFormatter.compress(indentedXml, "AndroidManifest.xml", "text.xml");
        assertFalse("Compressed XML between tags should not contain extra newlines", compressed.contains(">\n"));
        assertTrue("Tags should be preserved", compressed.startsWith("<manifest"));
    }

    @Test
    public void testIsJsonAndIsXmlDetection() {
        assertTrue(CodeFormatter.isJson("{\"a\":1}", "test.json", null));
        assertTrue(CodeFormatter.isJson("[1, 2, 3]", null, "source.json"));
        assertTrue(CodeFormatter.isXml("<root></root>", "test.xml", null));
        assertFalse(CodeFormatter.isJson("plain text", "test.txt", null));
    }

    @Test
    public void testXmlPreservesQuotedAttributeAnglesAndSpaces() throws Exception {
        String xml = "<root><item expr=\"a > b\" label=\"keep   spaces\"/></root>";
        String formatted = CodeFormatter.format(xml, "layout.xml", "text.xml", "  ");
        assertTrue(formatted.contains("expr=\"a > b\""));
        assertTrue(formatted.contains("label=\"keep   spaces\""));

        String compressed = CodeFormatter.compress(formatted, "layout.xml", "text.xml");
        assertTrue(compressed.contains("expr=\"a > b\""));
        assertTrue(compressed.contains("label=\"keep   spaces\""));
    }

    @Test
    public void testBrokenJsonAndSmaliFormatting() throws Exception {
        assertEquals("{\"unclosed\": [1, 2", CodeFormatter.format("{\"unclosed\": [1, 2", "bad.json", "source.json"));
        String smali = ".method public foo()V\nconst/4 v0, 0x1\nreturn-void\n.end method";
        String formattedSmali = CodeFormatter.format(smali, "Foo.smali", "source.smali");
        assertTrue(formattedSmali.contains("    const/4 v0, 0x1"));
    }

    @Test
    public void htmlVoidElementsDoNotOpenIndentLevels() throws Exception {
        String html = "<div>\n<br>\n<span>x</span>\n</div>";
        String formatted = CodeFormatter.format(html, "index.html", "text.html.basic", "  ");
        assertTrue(formatted, formatted.contains("  <br>\n  <span>x</span>"));
        assertFalse(formatted, formatted.contains("    <span>x</span>"));
    }

    @Test
    public void htmlRawTextContentIsKeptVerbatim() throws Exception {
        String script = "if (a) {\n  b();\n}";
        String html = "<body><script>\n" + script + "\n</script></body>";
        String formatted = CodeFormatter.format(html, "index.html", "text.html.basic", "  ");
        assertTrue(formatted, formatted.contains(script));
    }

    @Test
    public void cssMinifierTightensStructureAndKeepsCalc() throws Exception {
        String css = "/* header */\n.card {\n  color: red;\n  margin: 0  1px;\n}\n"
                + ".wide { width: calc(100% - 10px); }\n";
        String minified = CodeFormatter.compress(css, "style.css", "source.css");
        assertEquals(".card{color:red;margin:0 1px}.wide{width:calc(100% - 10px)}", minified);
    }

    @Test
    public void cssScopeDoesNotFallIntoJsonBranch() {
        assertTrue(CodeFormatter.isCss("theme.css", null));
        assertTrue(CodeFormatter.isCss(null, "source.scss"));
        assertFalse(CodeFormatter.isJson("{ \"a\": 1 }", "style.css", "source.css"));
    }
}
