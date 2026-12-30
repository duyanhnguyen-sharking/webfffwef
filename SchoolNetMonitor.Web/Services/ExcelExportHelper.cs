using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace SchoolNetMonitor.Web.Services;

/// <summary>
/// Trình xuất bảng tính Excel chuẩn OpenXML (.xlsx) thuần C# (ECMA-376) không cần thư viện ngoài:
/// Tự động tách cột chuẩn trên mọi cấu hình vùng Windows (vi-VN / en-US), hỗ trợ đầy đủ tiếng Việt Unicode,
/// tiêu đề in đậm nền tối cố định dòng đầu (Freeze Pane), bật sẵn bộ lọc cột (AutoFilter) và tự căn độ rộng cột.
/// </summary>
public static class ExcelExportHelper
{
    public const string XlsxContentType = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static byte[] BuildXlsxBytes(
        string sheetName,
        IReadOnlyList<string> headers,
        IReadOnlyList<IReadOnlyList<string?>> rows)
    {
        var safeSheet = SanitizeSheetName(sheetName);
        var colCount = Math.Max(1, headers.Count);
        var widths = new double[colCount];

        for (var c = 0; c < colCount; c++)
        {
            var hLen = headers[c]?.Length ?? 6;
            widths[c] = Math.Max(10, hLen + 5);
        }

        foreach (var row in rows)
        {
            var limit = Math.Min(colCount, row.Count);
            for (var c = 0; c < limit; c++)
            {
                var val = row[c];
                if (string.IsNullOrEmpty(val)) continue;
                var firstLineLen = val.IndexOfAny(['\r', '\n']) is >= 0 and var idx ? idx : val.Length;
                var candidate = Math.Min(56, firstLineLen + 4);
                if (candidate > widths[c])
                {
                    widths[c] = candidate;
                }
            }
        }

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteEntry(zip, "[Content_Types].xml", BuildContentTypesXml());
            WriteEntry(zip, "_rels/.rels", BuildRootRelsXml());
            WriteEntry(zip, "xl/workbook.xml", BuildWorkbookXml(safeSheet));
            WriteEntry(zip, "xl/_rels/workbook.xml.rels", BuildWorkbookRelsXml());
            WriteEntry(zip, "xl/styles.xml", BuildStylesXml());
            WriteEntry(zip, "xl/worksheets/sheet1.xml", BuildWorksheetXml(headers, rows, widths));
        }

        return ms.ToArray();
    }

    private static void WriteEntry(ZipArchive zip, string entryPath, string xmlContent)
    {
        var entry = zip.CreateEntry(entryPath, CompressionLevel.Fastest);
        using var stream = entry.Open();
        using var writer = new StreamWriter(stream, Utf8NoBom);
        writer.Write(xmlContent);
    }

    private static string BuildContentTypesXml() =>
        """
        <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
          <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
          <Default Extension="xml" ContentType="application/xml"/>
          <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
          <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
          <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
        </Types>
        """;

    private static string BuildRootRelsXml() =>
        """
        <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
          <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
        </Relationships>
        """;

    private static string BuildWorkbookXml(string safeSheetName) =>
        $"""
        <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
          <sheets>
            <sheet name="{EscapeXml(safeSheetName)}" sheetId="1" r:id="rId1"/>
          </sheets>
        </workbook>
        """;

    private static string BuildWorkbookRelsXml() =>
        """
        <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
          <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
          <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
        </Relationships>
        """;

    private static string BuildStylesXml() =>
        """
        <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
        <styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
          <fonts count="2">
            <font><sz val="10.5"/><color rgb="FF0F172A"/><name val="Segoe UI"/></font>
            <font><b/><sz val="10.5"/><color rgb="FFFFFFFF"/><name val="Segoe UI"/></font>
          </fonts>
          <fills count="4">
            <fill><patternFill patternType="none"/></fill>
            <fill><patternFill patternType="gray125"/></fill>
            <fill><patternFill patternType="solid"><fgColor rgb="FF0F172A"/><bgColor indexed="64"/></patternFill></fill>
            <fill><patternFill patternType="solid"><fgColor rgb="FFF1F5F9"/><bgColor indexed="64"/></patternFill></fill>
          </fills>
          <borders count="2">
            <border><left/><right/><top/><bottom/><diagonal/></border>
            <border>
              <left style="thin"><color rgb="FFCBD5E1"/></left>
              <right style="thin"><color rgb="FFCBD5E1"/></right>
              <top style="thin"><color rgb="FFCBD5E1"/></top>
              <bottom style="thin"><color rgb="FFCBD5E1"/></bottom>
              <diagonal/>
            </border>
          </borders>
          <cellStyleXfs count="1">
            <xf numFmtId="0" fontId="0" fillId="0" borderId="0"/>
          </cellStyleXfs>
          <cellXfs count="4">
            <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
            <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">
              <alignment vertical="center" wrapText="0"/>
            </xf>
            <xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1">
              <alignment vertical="center" wrapText="1"/>
            </xf>
            <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">
              <alignment vertical="center" wrapText="1"/>
            </xf>
          </cellXfs>
          <cellStyles count="1">
            <cellStyle name="Normal" xfId="0" builtinId="0"/>
          </cellStyles>
        </styleSheet>
        """;

    private static string BuildWorksheetXml(
        IReadOnlyList<string> headers,
        IReadOnlyList<IReadOnlyList<string?>> rows,
        double[] widths)
    {
        var colCount = Math.Max(1, headers.Count);
        var lastColName = GetColumnName(colCount - 1);
        var totalRows = rows.Count + 1;
        var dimensionRef = $"A1:{lastColName}{totalRows}";

        var sb = new StringBuilder(capacity: Math.Max(4096, rows.Count * colCount * 48));
        sb.Append("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>""");
        sb.Append("""<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">""");
        sb.Append($"<dimension ref=\"{dimensionRef}\"/>");
        sb.Append("""<sheetViews><sheetView tabSelected="1" workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>""");
        sb.Append("""<sheetFormatPr defaultRowHeight="19"/>""");

        sb.Append("<cols>");
        for (var c = 0; c < colCount; c++)
        {
            var idx1 = c + 1;
            var wStr = widths[c].ToString("0.##", CultureInfo.InvariantCulture);
            sb.Append($"<col min=\"{idx1}\" max=\"{idx1}\" width=\"{wStr}\" customWidth=\"1\"/>");
        }
        sb.Append("</cols>");

        sb.Append("<sheetData>");

        // Row 1: Header
        sb.Append("<row r=\"1\" ht=\"24\" customHeight=\"1\">");
        for (var c = 0; c < colCount; c++)
        {
            var cellRef = $"{GetColumnName(c)}1";
            AppendInlineStringCell(sb, cellRef, styleIndex: 1, headers[c] ?? $"Col{c + 1}");
        }
        sb.Append("</row>");

        // Data rows
        for (var r = 0; r < rows.Count; r++)
        {
            var excelRow = r + 2;
            var styleIdx = (r % 2 == 1) ? 3 : 2;
            var row = rows[r];
            sb.Append($"<row r=\"{excelRow}\">");

            for (var c = 0; c < colCount; c++)
            {
                var cellRef = $"{GetColumnName(c)}{excelRow}";
                var raw = c < row.Count ? row[c] : string.Empty;
                if (TryFormatCleanNumber(raw, out var numericLiteral))
                {
                    sb.Append($"<c r=\"{cellRef}\" s=\"{styleIdx}\"><v>{numericLiteral}</v></c>");
                }
                else
                {
                    AppendInlineStringCell(sb, cellRef, styleIdx, raw ?? string.Empty);
                }
            }

            sb.Append("</row>");
        }

        sb.Append("</sheetData>");
        sb.Append($"<autoFilter ref=\"{dimensionRef}\"/>");
        sb.Append("</worksheet>");
        return sb.ToString();
    }

    private static void AppendInlineStringCell(StringBuilder sb, string cellRef, int styleIndex, string value)
    {
        var clean = SanitizeXmlText(value);
        if (clean.Length > 32000)
        {
            clean = clean[..32000] + "...";
        }

        sb.Append($"<c r=\"{cellRef}\" s=\"{styleIndex}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">");
        sb.Append(EscapeXml(clean));
        sb.Append("</t></is></c>");
    }

    private static bool TryFormatCleanNumber(string? raw, out string numericLiteral)
    {
        numericLiteral = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        var s = raw.Trim();
        // Keep strings with leading zero (like "0123") as text so leading zeros are preserved.
        if (s.Length > 1 && s[0] == '0' && s[1] != '.')
        {
            return false;
        }
        if (s.Length > 2 && s[0] == '-' && s[1] == '0' && s[2] != '.')
        {
            return false;
        }

        if (long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out var lVal))
        {
            numericLiteral = lVal.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        if (double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var dVal)
            && !double.IsNaN(dVal)
            && !double.IsInfinity(dVal))
        {
            numericLiteral = dVal.ToString(CultureInfo.InvariantCulture);
            return true;
        }

        return false;
    }

    private static string GetColumnName(int zeroBasedIndex)
    {
        var n = zeroBasedIndex;
        var chars = new Stack<char>();
        while (n >= 0)
        {
            chars.Push((char)('A' + (n % 26)));
            n = (n / 26) - 1;
        }
        return new string(chars.ToArray());
    }

    private static string SanitizeSheetName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return "Report";
        var sb = new StringBuilder();
        foreach (var ch in name.Trim())
        {
            if (ch is '\\' or '/' or '?' or '*' or '[' or ']' or ':') continue;
            if (char.IsControl(ch)) continue;
            sb.Append(ch);
            if (sb.Length >= 31) break;
        }
        return sb.Length > 0 ? sb.ToString() : "Report";
    }

    private static string SanitizeXmlText(string input)
    {
        var sb = new StringBuilder(input.Length);
        foreach (var ch in input)
        {
            if (ch == '\t' || ch == '\n' || ch == '\r' || (ch >= 0x20 && ch <= 0xD7FF) || (ch >= 0xE000 && ch <= 0xFFFD))
            {
                sb.Append(ch);
            }
        }
        return sb.ToString();
    }

    private static string EscapeXml(string text) =>
        text.Replace("&", "&amp;", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal)
            .Replace("\"", "&quot;", StringComparison.Ordinal)
            .Replace("'", "&apos;", StringComparison.Ordinal);
}
