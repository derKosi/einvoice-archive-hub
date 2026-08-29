using System.Net;
using System.Text;
using System.Text.Json;
using EInvoiceArchiveHub;
using Xunit;

namespace EInvoiceArchiveHub.Tests;

/// <summary>
/// Offline-Tests gegen einen Stub-HTTP-Handler (kein laufender Hub nötig).
/// Verifiziert: Content-Type-Routing XML/PDF, Report-Parsing, Fehler->
/// ArchiveApiException, Filter-Query-Bau, URL-Helfer.
/// </summary>
public sealed class ArchiveHubClientTests
{
    private const string ValidXmlReport = """
        {
          "valid": true,
          "scenario": "XRechnung 3.0.2 (UBL Invoice)",
          "spec_id": "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0",
          "duration_ms": 42,
          "findings": [
            {"severity": "warning", "flag": "schematron", "rule": "BR-DE-TMP-32",
             "text": "Eine Rechnung sollte ...", "location": "/ubl:Invoice[1]", "scenario": "XRechnung 3.0.2 (UBL Invoice)"}
          ],
          "business": {"invoice_number": "RE-2026-000001", "issue_date": "2026-03-01", "currency": "EUR"}
        }
        """;

    private const string IngestResult = """
        {
          "doc_id": "74fb09c609d5fba1",
          "valid": true,
          "scenario": "XRechnung 3.0.2 (UBL Invoice)",
          "findings": 1,
          "business": {"supplier_name": "Muster GmbH"},
          "view_url": "/doc/74fb09c609d5fba1"
        }
        """;

    private static byte[] XmlBytes() => Encoding.UTF8.GetBytes("""<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"/>""");

    private static byte[] PdfBytes() => "%PDF-1.7 fake"u8.ToArray();

    [Fact]
    public async Task Validate_sends_xml_content_type_and_parses_report()
    {
        string? seenCt = null;
        var http = StubHttp((req, _) =>
        {
            seenCt = req.Content?.Headers.ContentType?.MediaType;
            return (200, ValidXmlReport);
        });

        using var client = new ArchiveHubClient(http);
        var report = await client.ValidateAsync(XmlBytes(), "rechnung.xml");

        Assert.Equal("application/xml", seenCt);
        Assert.True(report.Valid);
        Assert.Equal("XRechnung 3.0.2 (UBL Invoice)", report.Scenario);
        Assert.Equal(42, report.DurationMs);
        var finding = Assert.Single(report.Findings);
        Assert.Equal("warning", finding.Severity);
        Assert.Equal("BR-DE-TMP-32", finding.Rule);
        Assert.Equal("RE-2026-000001", report.Business.GetProperty("invoice_number").GetString());
    }

    [Fact]
    public async Task Validate_pdf_gets_pdf_content_type()
    {
        string? seenCt = null;
        var http = StubHttp((req, _) =>
        {
            seenCt = req.Content?.Headers.ContentType?.MediaType;
            return (200, ValidXmlReport);
        });

        using var client = new ArchiveHubClient(http);
        await client.ValidateAsync(PdfBytes(), "beleg.pdf");
        Assert.Equal("application/pdf", seenCt);
    }

    [Fact]
    public async Task Ingest_parses_result_and_view_url()
    {
        var http = StubHttp((_, _) => (200, IngestResult));
        using var client = new ArchiveHubClient(http);

        var result = await client.IngestAsync(XmlBytes());
        Assert.Equal("74fb09c609d5fba1", result.DocId);
        Assert.True(result.Valid);
        Assert.NotNull(result.ViewUrl);
        Assert.Equal("Muster GmbH", result.Business.GetProperty("supplier_name").GetString());
    }

    [Fact]
    public async Task Error_response_raises_archive_api_exception()
    {
        var http = StubHttp((_, _) => (422, """{"error": "Kein E-Rechnungs-XML im PDF", "details": ["Kein Anhang"]}"""));
        using var client = new ArchiveHubClient(http);

        var ex = await Assert.ThrowsAsync<ArchiveApiException>(
            () => client.IngestAsync(PdfBytes(), "broken.pdf"));
        Assert.Equal(422, ex.StatusCode);
        Assert.Contains("Kein E-Rechnungs-XML", ex.Message);
    }

    [Fact]
    public async Task Entries_builds_filter_query()
    {
        string? seenPath = null;
        var http = StubHttp((req, _) =>
        {
            seenPath = req.RequestUri!.PathAndQuery;
            return (200, """
                [
                  {"doc_id": "abc123", "sha256": "deadbeef", "valid": true,
                   "scenario": "XRechnung 3.0.2 (UBL Invoice)", "business": {}, "entry_hash": "cafe"}
                ]
                """);
        });
        using var client = new ArchiveHubClient(http);

        var entries = await client.EntriesAsync(q: "Muster", valid: true, dateFrom: "2026-01-01", dateTo: "2026-12-31");

        Assert.Equal("/api/entries?q=Muster&valid=1&from=2026-01-01&to=2026-12-31", seenPath);
        var entry = Assert.Single(entries);
        Assert.Equal("abc123", entry.DocId);
        Assert.True(entry.Valid);
    }

    [Fact]
    public void Viewer_and_entry_urls_are_built_from_base()
    {
        using var client = new ArchiveHubClient("http://hub.local:8731");
        Assert.Equal("http://hub.local:8731/doc/xyz", client.ViewerUrl("xyz").ToString());
        Assert.Equal("http://hub.local:8731/entry/xyz", client.EntryUrl("xyz").ToString());
    }

    [Fact]
    public void Invalid_base_uri_throws()
    {
        Assert.Throws<ArgumentException>(() => new ArchiveHubClient("not a url"));
    }

    // ---------- Stub ----------

    private static HttpClient StubHttp(Func<HttpRequestMessage, CancellationToken, (int Status, string Body)> responder)
    {
        var handler = new StubHandler(responder);
        return new HttpClient(handler) { BaseAddress = new Uri("http://stub.local") };
    }

    private sealed class StubHandler(Func<HttpRequestMessage, CancellationToken, (int, string)> responder)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var (status, body) = responder(request, cancellationToken);
            return Task.FromResult(new HttpResponseMessage((HttpStatusCode)status)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
                RequestMessage = request,
            });
        }
    }
}
