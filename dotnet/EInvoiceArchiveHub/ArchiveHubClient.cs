using System.Net.Http.Json;
using System.Text;
using System.Text.Json;

namespace EInvoiceArchiveHub;

/// <summary>Ein Validierungs-Befund (aus der KoSIT-Schematron-/XSD-Pipeline).</summary>
public sealed record Finding(
    string Severity,
    string Flag,
    string? Rule,
    string Text,
    string? Location,
    string? Scenario);

/// <summary>Ergebnis von Validate-Only (prüft ohne Archivierung).</summary>
public sealed record ValidationReport(
    bool Valid,
    string? Scenario,
    string? SpecId,
    int DurationMs,
    IReadOnlyList<Finding> Findings,
    JsonElement Business);

/// <summary>Ergebnis von Ingest (validieren + archivieren).</summary>
public sealed record IngestResult(
    string DocId,
    bool Valid,
    string? Scenario,
    int Findings,
    JsonElement Business,
    string? ViewUrl);

/// <summary>Archiv-Eintrag aus /api/entries.</summary>
public sealed record Entry(
    string DocId,
    string Sha256,
    bool Valid,
    string? Scenario,
    JsonElement Business,
    string EntryHash);

/// <summary>Fehler der Archive-API (HTTP-Status + Servermeldung).</summary>
public sealed class ArchiveApiException : Exception
{
    /// <summary>HTTP-Statuscode der fehlgeschlagenen Antwort.</summary>
    public int StatusCode { get; }

    /// <summary>Erzeugt die Ausnahme aus HTTP-Status und Servermeldung.</summary>
    public ArchiveApiException(int statusCode, string message) : base($"HTTP {statusCode}: {message}")
        => StatusCode = statusCode;
}

/// <summary>
/// .NET-Client für die einvoice-archive-hub API (Self-Hosted / On-Prem).
///
/// Installieren: dotnet add package EInvoiceArchiveHub
/// Voraussetzung: ein laufender Hub (Docker: docs/deploy-docker.md).
///
/// Beispiel:
/// <code>
/// var hub = new ArchiveHubClient("http://localhost:8731");
///
/// // 1) Senden-Preview: darf diese Rechnung raus?
/// var report = await hub.ValidateFileAsync("rechnung.xml");
/// if (!report.Valid)
///     foreach (var f in report.Findings.Where(f => f.Severity is "error" or "fatal"))
///         Console.WriteLine($"{f.Rule}: {f.Text}");
///
/// // 2) GoBD-archivieren + Viewer-Link
/// var result = await hub.IngestFileAsync("rechnung.xml");
/// Console.WriteLine($"archiviert: {result.DocId} → {result.ViewUrl}");
/// </code>
/// </summary>
public sealed class ArchiveHubClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly bool _ownsHttp;

    /// <summary>Erzeugt einen Client. baseUri z. B. "http://localhost:8731".</summary>
    public ArchiveHubClient(string baseUri, HttpMessageHandler? handler = null)
    {
        if (!Uri.TryCreate(baseUri.TrimEnd('/'), UriKind.Absolute, out var uri))
            throw new ArgumentException($"Ungültige Basis-URL: {baseUri}", nameof(baseUri));

        _http = handler is null ? new HttpClient() : new HttpClient(handler, disposeHandler: true);
        _ownsHttp = handler is null;
        _http.BaseAddress = uri;
        _http.Timeout = TimeSpan.FromSeconds(120);
    }

    internal ArchiveHubClient(HttpClient http) { _http = http; _ownsHttp = false; }

    // ---------- Validate-only ----------

    /// <summary>Prüft XML oder ZUGFeRD-PDF, ohne zu archivieren (Sende-Preview / CI-Gate).</summary>
    public async Task<ValidationReport> ValidateAsync(byte[] document, string filename = "invoice.xml", CancellationToken ct = default)
    {
        using var content = BuildContent(document, filename);
        using var resp = await _http.PostAsync("/api/validate", content, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        EnsureOk(resp, body);
        return ParseReport(body);
    }

    /// <summary>Validate-only aus Datei (XML oder .pdf).</summary>
    public async Task<ValidationReport> ValidateFileAsync(string path, CancellationToken ct = default)
        => await ValidateAsync(await File.ReadAllBytesAsync(path, ct), Path.GetFileName(path), ct).ConfigureAwait(false);

    // ---------- Ingest ----------

    /// <summary>Validiert und archiviert; liefert DocId + Viewer-URL.</summary>
    public async Task<IngestResult> IngestAsync(byte[] document, string filename = "upload.xml", CancellationToken ct = default)
    {
        using var content = BuildContent(document, filename);
        using var resp = await _http.PostAsync("/api/ingest", content, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        EnsureOk(resp, body);

        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        return new IngestResult(
            root.GetProperty("doc_id").GetString()!,
            root.GetProperty("valid").GetBoolean(),
            root.TryGetProperty("scenario", out var sc) ? sc.GetString() : null,
            root.TryGetProperty("findings", out var fi) ? fi.GetInt32() : 0,
            root.TryGetProperty("business", out var bi) ? bi.Clone() : default,
            root.TryGetProperty("view_url", out var vu) && vu.ValueKind == JsonValueKind.String ? vu.GetString() : null);
    }

    /// <summary>Ingest aus Datei (XML oder .pdf).</summary>
    public async Task<IngestResult> IngestFileAsync(string path, CancellationToken ct = default)
        => await IngestAsync(await File.ReadAllBytesAsync(path, ct), Path.GetFileName(path), ct).ConfigureAwait(false);

    // ---------- Abfragen ----------

    /// <summary>Archiv-Einträge mit Filtern (alle optional).</summary>
    public async Task<IReadOnlyList<Entry>> EntriesAsync(
        string? q = null, bool? valid = null, string? dateFrom = null, string? dateTo = null, CancellationToken ct = default)
    {
        var query = new List<string>();
        if (!string.IsNullOrWhiteSpace(q)) query.Add("q=" + Uri.EscapeDataString(q));
        if (valid is not null) query.Add("valid=" + (valid.Value ? "1" : "0"));
        if (!string.IsNullOrWhiteSpace(dateFrom)) query.Add("from=" + Uri.EscapeDataString(dateFrom));
        if (!string.IsNullOrWhiteSpace(dateTo)) query.Add("to=" + Uri.EscapeDataString(dateTo));

        var path = "/api/entries" + (query.Count > 0 ? "?" + string.Join("&", query) : "");
        using var resp = await _http.GetAsync(path, ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        EnsureOk(resp, body);

        using var doc = JsonDocument.Parse(body);
        var list = new List<Entry>();
        foreach (var el in doc.RootElement.EnumerateArray())
        {
            list.Add(new Entry(
                el.GetProperty("doc_id").GetString()!,
                el.GetProperty("sha256").GetString()!,
                el.GetProperty("valid").GetBoolean(),
                el.TryGetProperty("scenario", out var sc) ? sc.GetString() : null,
                el.TryGetProperty("business", out var bi) ? bi.Clone() : default,
                el.TryGetProperty("entry_hash", out var eh) ? eh.GetString() ?? "" : ""));
        }
        return list;
    }

    /// <summary>Lädt das Original-XML eines Belegs (SHA-256-Hash aus Entry.Sha256).</summary>
    public async Task<byte[]> DownloadXmlAsync(string sha256, CancellationToken ct = default)
    {
        using var resp = await _http.GetAsync($"/blob/{sha256}.xml", ct).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        EnsureOk(resp, body);
        return Encoding.UTF8.GetBytes(body);
    }

    /// <summary>URL zum eingebetteten KoSIT-XRechnung-Viewer (iframe-fähig).</summary>
    public Uri ViewerUrl(string docId) => new(_http.BaseAddress!, $"/doc/{Uri.EscapeDataString(docId)}");

    /// <summary>URL zur Detailseite eines Eintrags.</summary>
    public Uri EntryUrl(string docId) => new(_http.BaseAddress!, $"/entry/{Uri.EscapeDataString(docId)}");

    // ---------- intern ----------

    private static ByteArrayContent BuildContent(byte[] document, string filename)
    {
        var isPdf = filename.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase)
                    || (document.Length > 5 && document[0] == (byte)'%' && document[1] == (byte)'P');
        var content = new ByteArrayContent(document);
        content.Headers.ContentType = new(isPdf ? "application/pdf" : "application/xml");
        return content;
    }

    private static void EnsureOk(HttpResponseMessage resp, string body)
    {
        if (resp.IsSuccessStatusCode) return;
        string message = body;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var err))
                message = err.GetString() ?? body;
        }
        catch (JsonException) { /* Body war kein JSON — Rohfassung verwenden */ }
        throw new ArchiveApiException((int)resp.StatusCode, message);
    }

    private static ValidationReport ParseReport(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;

        var findings = new List<Finding>();
        if (root.TryGetProperty("findings", out var arr) && arr.ValueKind == JsonValueKind.Array)
        {
            foreach (var f in arr.EnumerateArray())
            {
                findings.Add(new Finding(
                    f.TryGetProperty("severity", out var s) ? s.GetString() ?? "error" : "error",
                    f.TryGetProperty("flag", out var fl) ? fl.GetString() ?? "" : "",
                    f.TryGetProperty("rule", out var r) && r.ValueKind == JsonValueKind.String ? r.GetString() : null,
                    f.TryGetProperty("text", out var t) ? t.GetString() ?? "" : "",
                    f.TryGetProperty("location", out var l) && l.ValueKind == JsonValueKind.String ? l.GetString() : null,
                    f.TryGetProperty("scenario", out var sc) && sc.ValueKind == JsonValueKind.String ? sc.GetString() : null));
            }
        }

        return new ValidationReport(
            root.GetProperty("valid").GetBoolean(),
            root.TryGetProperty("scenario", out var scenario) ? scenario.GetString() : null,
            root.TryGetProperty("spec_id", out var spec) ? spec.GetString() : null,
            root.TryGetProperty("duration_ms", out var dur) ? dur.GetInt32() : 0,
            findings,
            root.TryGetProperty("business", out var business) ? business.Clone() : default);
    }

    /// <summary>Gibt den zugrunde liegenden HttpClient frei, sofern im Besitz.</summary>
    public void Dispose()
    {
        if (_ownsHttp) _http.Dispose();
    }
}
