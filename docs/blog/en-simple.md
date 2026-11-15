# Why Saving Invoice PDFs Won't Be Enough — And How an E-Invoice Archive Keeps Things Simple

Germany is moving step by step toward mandatory electronic invoicing (with general rules taking full effect by 2028). Many businesses still think of an e-invoice as a PDF sent by email — but legally, a PDF alone will no longer be enough.

---

## The Problem: A PDF Is Just the Picture, XML Is the Real Invoice

In a modern e-invoice (such as XRechnung or ZUGFeRD), the actual invoice data lives inside a structured **XML file**. The PDF is only there so humans can read it easily.

When tax auditors check your records, they check the structured XML data. If you only save the PDF, you lose the data that proves your invoice is valid.

---

## What `einvoice-archive-hub` Does

**einvoice-archive-hub** is a lightweight tool that checks, explains, and safely stores e-invoices in four steps:

1. **Checks the file:** It verifies whether an XML invoice follows the official rules. If you receive a ZUGFeRD PDF, it automatically pulls out the hidden XML inside it.
2. **Explains mistakes in plain language:** Instead of leaving you with technical error codes, it points out practical issues (like missing line totals or unclear discount terms) and gives you a short message you can send back to the supplier.
3. **Stores it tamper-proof:** Every invoice gets a digital fingerprint (hash) and is stored in an append-only archive so nobody can secretly alter old records. Optional official timestamps can be added too.
4. **Prepares exports:** Valid invoices can be exported cleanly for tax audits (Z7/GDPdU) or forwarded to accounting systems like DATEV.

---

## No AI, No Guesswork

This tool does **not** use Artificial Intelligence. Every check is based on fixed official rules and math. That means:

- You always get the exact same, predictable answer.
- There is no "AI guessing."
- Regulations like the **EU AI Act** do not apply because no AI system is involved.

---

## Who Is It For?

- **Accounting & Tax Teams:** Automatically collect invoices from an email inbox, check them, and pass clean records to accounting.
- **Software Vendors:** Connect via a simple HTTP API, Python, or .NET.
- **IT & DevOps Teams:** Run it in Docker or check invoice templates automatically in CI/CD pipelines — without needing Java.
