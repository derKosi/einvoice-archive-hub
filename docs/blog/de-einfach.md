# Warum E-Rechnungen bald nicht mehr als PDF reichen — und wie ein digitales Archiv einfach funktioniert

Ab den nächsten Jahren müssen Unternehmen Rechnungen schrittweise als **echte E-Rechnung** (XML-Datei) austauschen — spätestens ab 2028 gilt die Ausstellungspflicht generell. Viele denken dabei noch an ein PDF per E-Mail. Genau das reicht künftig aber nicht mehr aus.

---

## Das Problem: Ein PDF ist wie ein Foto, das XML ist das Original

Bei einer E-Rechnung steckt die eigentliche Rechnung in einer strukturierten Datei (XML). Ein PDF ist nur noch die „Ansicht zum Lesen“.

Wenn das Finanzamt später prüft, schaut es auf diese XML-Daten. Wer nur ein PDF abheftet, verliert die eigentlichen Rechnungsdaten — im schlimmsten Fall gibt es Ärger beim Vorsteuerabzug oder bei der Betriebsprüfung.

---

## Was macht `einvoice-archive-hub`?

**einvoice-archive-hub** ist ein digitales Prüf- und Ablagewerkzeug für E-Rechnungen (XRechnung & ZUGFeRD). Es übernimmt vier Aufgaben automatisch:

1. **Prüfen:** Stimmt die XML-Rechnung nach den offiziellen Regeln? (Und falls sie als ZUGFeRD-PDF ankommt, holt das Programm das versteckte XML automatisch heraus.)
2. **Verständlich erklären:** Statt nur „Fehler Code XYZ“ zu melden, zeigt das System verständlich an, was nicht stimmt — zum Beispiel wenn Rabatte (Skonto) unklar eingetragen sind oder Summen fehlen — und erstellt direkt einen kurzen Text, den man an den Lieferanten schicken kann.
3. **Sicher ablegen (GoBD):** Jede Rechnung bekommt einen digitalen Fingerabdruck (Hash) und wird so gespeichert, dass nachträgliche Änderungen sofort auffallen. Auf Wunsch kommt ein offizieller Zeitstempel dazu.
4. **Weitergeben:** Gültige Rechnungen lassen sich geordnet für **DATEV** oder für den **Betriebsprüfer (Z7/GDPdU)** exportieren.

---

## Warum ohne „KI“?

In diesem Programm steckt **keine Künstliche Intelligenz**, die rät oder schätzt. Alles läuft nach festen, amtlichen Regeln und mathematischen Prüfsummen. Das heißt:

- Das Ergebnis ist immer nachvollziehbar und wiederholbar.
- Es gibt keine „KI-Fehler“.
- Der **EU AI Act** (das europäische KI-Gesetz) spielt dafür keine Rolle, weil schlicht keine KI eingesetzt wird.

---

## Für wen lohnt sich das?

- **Büros & Kanzleien:** Eingehende E-Rechnungen automatisch aus dem E-Mail-Postfach einsammeln, prüfen und sauber an DATEV übergeben.
- **Software-Anbieter:** Als fertiges Modul im Hintergrund per Schnittstelle anbinden.
- **IT-Teams:** Selbst auf dem eigenen Server (z. B. per Docker) betreiben — ohne komplizierte Java-Installation.
