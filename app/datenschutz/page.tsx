import { Shield } from 'lucide-react'
import type { Metadata } from 'next'

export const metadata: Metadata = {
  title: 'Datenschutz - SecureScan',
  description: 'Datenschutzerklaerung.',
}

export default function DatenschutzPage() {
  return (
    <div className="mx-auto w-full max-w-[800px] px-4 sm:px-6 py-12">
      <div className="flex items-center gap-3 mb-8">
        <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
          <Shield className="w-5 h-5 text-primary" />
        </div>
        <h1 className="font-display text-2xl font-bold">Datenschutzerklaerung</h1>
      </div>

      <div className="space-y-8">
        <section>
          <h2 className="text-lg font-semibold mb-3">1. Datenschutz auf einen Blick</h2>
          <h3 className="text-base font-medium mt-4 mb-2">Allgemeine Hinweise</h3>
          <p className="text-muted-foreground leading-relaxed">
            Die folgenden Hinweise geben einen einfachen Ueberblick darueber, was mit Ihren
            personenbezogenen Daten passiert, wenn Sie diese Website besuchen. Personenbezogene
            Daten sind alle Daten, mit denen Sie persoenlich identifiziert werden koennen.
          </p>
          <h3 className="text-base font-medium mt-4 mb-2">Datenerfassung auf dieser Website</h3>
          <p className="text-muted-foreground leading-relaxed">
            Die Datenverarbeitung auf dieser Website erfolgt durch den Websitebetreiber. Dessen
            Kontaktdaten koennen Sie dem Abschnitt &bdquo;Hinweis zur verantwortlichen Stelle&ldquo; in dieser
            Datenschutzerklaerung entnehmen.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">2. Verantwortliche Stelle</h2>
          <p className="text-muted-foreground leading-relaxed">
            [Firmenname / Vor- und Nachname]<br />
            [Strasse und Hausnummer]<br />
            [PLZ und Ort]<br />
            E-Mail: [E-Mail-Adresse]
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">3. Hosting</h2>
          <p className="text-muted-foreground leading-relaxed">
            Diese Website wird bei einem externen Dienstleister gehostet (Hoster). Die
            personenbezogenen Daten, die auf dieser Website erfasst werden, werden auf den Servern
            des Hosters gespeichert. Hierbei kann es sich v. a. um IP-Adressen, Kontaktanfragen,
            Meta- und Kommunikationsdaten, Vertragsdaten, Kontaktdaten, Namen, Websitezugriffe und
            sonstige Daten, die ueber eine Website generiert werden, handeln.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">4. Allgemeine Hinweise und Pflichtinformationen</h2>
          <h3 className="text-base font-medium mt-4 mb-2">Datenschutz</h3>
          <p className="text-muted-foreground leading-relaxed">
            Die Betreiber dieser Seiten nehmen den Schutz Ihrer persoenlichen Daten sehr ernst. Wir
            behandeln Ihre personenbezogenen Daten vertraulich und entsprechend den gesetzlichen
            Datenschutzvorschriften sowie dieser Datenschutzerklaerung.
          </p>
          <h3 className="text-base font-medium mt-4 mb-2">Ihre Rechte</h3>
          <p className="text-muted-foreground leading-relaxed">
            Sie haben jederzeit das Recht, unentgeltlich Auskunft ueber Herkunft, Empfaenger und Zweck
            Ihrer gespeicherten personenbezogenen Daten zu erhalten. Sie haben ausserdem ein Recht,
            die Berichtigung oder Loeschung dieser Daten zu verlangen. Wenn Sie eine Einwilligung zur
            Datenverarbeitung erteilt haben, koennen Sie diese Einwilligung jederzeit fuer die Zukunft
            widerrufen. Ausserdem haben Sie das Recht, unter bestimmten Umstaenden die Einschraenkung
            der Verarbeitung Ihrer personenbezogenen Daten zu verlangen.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">5. Datenerfassung auf dieser Website</h2>
          <h3 className="text-base font-medium mt-4 mb-2">Cookies</h3>
          <p className="text-muted-foreground leading-relaxed">
            Unsere Internetseiten verwenden so genannte &bdquo;Cookies&ldquo;. Cookies sind kleine Datenpakete
            und richten auf Ihrem Endgeraet keinen Schaden an. Sie werden entweder voruebergehend fuer
            die Dauer einer Sitzung (Session-Cookies) oder dauerhaft (permanente Cookies) auf Ihrem
            Endgeraet gespeichert. Session-Cookies werden nach Ende Ihres Besuchs automatisch geloescht.
            Permanente Cookies bleiben auf Ihrem Endgeraet gespeichert, bis Sie diese selbst loeschen
            oder eine automatische Loeschung durch Ihren Webbrowser erfolgt.
          </p>
          <p className="text-muted-foreground leading-relaxed mt-2">
            Sie koennen Ihren Browser so einstellen, dass Sie ueber das Setzen von Cookies informiert
            werden und Cookies nur im Einzelfall erlauben, die Annahme von Cookies fuer bestimmte
            Faelle oder generell ausschliessen sowie das automatische Loeschen der Cookies beim
            Schliessen des Browsers aktivieren.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">6. Analyse-Tools und Werbung</h2>
          <h3 className="text-base font-medium mt-4 mb-2">Google Analytics</h3>
          <p className="text-muted-foreground leading-relaxed">
            Diese Website nutzt Funktionen des Webanalysedienstes Google Analytics. Anbieter ist die
            Google Ireland Limited (&bdquo;Google&ldquo;), Gordon House, Barrow Street, Dublin 4, Irland.
          </p>
          <p className="text-muted-foreground leading-relaxed mt-2">
            Google Analytics ermoeglicht es dem Websitebetreiber, das Verhalten der Websitebesucher
            zu analysieren. Hierbei erhaelt der Websitebetreiber verschiedene Nutzungsdaten, wie z. B.
            Seitenaufrufe, Verweildauer, verwendete Betriebssysteme und Herkunft des Nutzers.
          </p>
          <p className="text-muted-foreground leading-relaxed mt-2">
            Google Analytics verwendet Technologien, die die Wiedererkennung des Nutzers zum Zwecke
            der Analyse des Nutzerverhaltens ermoeglichen (z. B. Cookies oder Device-Fingerprinting).
            Die von Google erfassten Informationen ueber die Benutzung dieser Website werden in der
            Regel an einen Server von Google in den USA uebertragen und dort gespeichert.
          </p>
          <p className="text-muted-foreground leading-relaxed mt-2">
            Die Nutzung dieses Dienstes erfolgt auf Grundlage Ihrer Einwilligung gem. Art. 6 Abs. 1
            lit. a DSGVO. Die Einwilligung ist jederzeit widerrufbar.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">7. Speicherung von Scan-Daten</h2>
          <p className="text-muted-foreground leading-relaxed">
            Bei Durchfuehrung eines Security-Scans werden die Scan-Ergebnisse (URL, Befunde,
            Schweregrade, Score) in unserer Datenbank gespeichert. Es werden maximal die letzten
            10 Scan-Ergebnisse vorgehalten; aeltere Eintraege werden automatisch geloescht. Die
            gespeicherten Daten dienen ausschliesslich der Darstellung der Scan-Historie und
            Ergebnisberichte.
          </p>
        </section>

        <section>
          <h2 className="text-lg font-semibold mb-3">8. Aenderung dieser Datenschutzerklaerung</h2>
          <p className="text-muted-foreground leading-relaxed">
            Wir behalten uns vor, diese Datenschutzerklaerung anzupassen, damit sie stets den
            aktuellen rechtlichen Anforderungen entspricht oder um Aenderungen unserer Leistungen
            in der Datenschutzerklaerung umzusetzen.
          </p>
        </section>
      </div>
    </div>
  )
}
