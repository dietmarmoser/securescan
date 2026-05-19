import { Shield } from 'lucide-react'
import type { Metadata } from 'next'

export const metadata: Metadata = {
  title: 'Impressum - SecureScan',
  description: 'Impressum und Anbieterkennzeichnung.',
}

export default function ImpressumPage() {
  return (
    <div className="mx-auto w-full max-w-[800px] px-4 sm:px-6 py-12">
      <div className="flex items-center gap-3 mb-8">
        <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
          <Shield className="w-5 h-5 text-primary" />
        </div>
        <h1 className="font-display text-2xl font-bold">Impressum</h1>
      </div>

      <div className="space-y-8">
        <section>
          <h2 className="text-lg font-semibold mb-3">Angaben gem. 5 TMG</h2>
          <p className="text-muted-foreground leading-relaxed">
            [Firmenname / Vor- und Nachname]<br />
            [Strasse und Hausnummer]<br />
            [PLZ und Ort]<br />
            [Land]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Kontakt</h2>
          <p className="text-muted-foreground leading-relaxed">
            Telefon: [Telefonnummer]<br />
            E-Mail: [E-Mail-Adresse]<br />
            Webseite: [URL]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Vertreten durch</h2>
          <p className="text-muted-foreground leading-relaxed">
            [Name des Vertretungsberechtigten]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Umsatzsteuer-Identifikationsnummer</h2>
          <p className="text-muted-foreground leading-relaxed">
            Umsatzsteuer-Identifikationsnummer gem. 27a Umsatzsteuergesetz:<br />
            [USt-IdNr.]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Verantwortlich fuer den Inhalt nach 55 Abs. 2 RStV</h2>
          <p className="text-muted-foreground leading-relaxed">
            [Name]<br />
            [Adresse]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Haftungsausschluss</h2>
          <h3 className="text-base font-medium mt-4 mb-2">Haftung fuer Inhalte</h3>
          <p className="text-muted-foreground leading-relaxed">
            Die Inhalte unserer Seiten wurden mit groesster Sorgfalt erstellt. Fuer die Richtigkeit,
            Vollstaendigkeit und Aktualitaet der Inhalte koennen wir jedoch keine Gewaehr uebernehmen.
            Als Diensteanbieter sind wir gem. 7 Abs. 1 TMG fuer eigene Inhalte auf diesen Seiten
            nach den allgemeinen Gesetzen verantwortlich. Nach 8 bis 10 TMG sind wir als
            Diensteanbieter jedoch nicht verpflichtet, uebermittelte oder gespeicherte fremde
            Informationen zu ueberwachen oder nach Umstaenden zu forschen, die auf eine rechtswidrige
            Taetigkeit hinweisen.
          </p>
          <h3 className="text-base font-medium mt-4 mb-2">Haftung fuer Links</h3>
          <p className="text-muted-foreground leading-relaxed">
            Unser Angebot enthaelt Links zu externen Websites Dritter, auf deren Inhalte wir keinen
            Einfluss haben. Deshalb koennen wir fuer diese fremden Inhalte auch keine Gewaehr uebernehmen.
            Fuer die Inhalte der verlinkten Seiten ist stets der jeweilige Anbieter oder Betreiber der
            Seiten verantwortlich.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">Urheberrecht</h2>
          <p className="text-muted-foreground leading-relaxed">
            Die durch die Seitenbetreiber erstellten Inhalte und Werke auf diesen Seiten unterliegen
            dem deutschen Urheberrecht. Die Vervielfaeltigung, Bearbeitung, Verbreitung und jede Art der
            Verwertung ausserhalb der Grenzen des Urheberrechtes beduerfen der schriftlichen Zustimmung
            des jeweiligen Autors bzw. Erstellers.
          </p>
        </section>
      </div>
    </div>
  )
}
