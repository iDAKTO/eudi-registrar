<!--
  Copyright 2026 iDAKTO SAS. Licensed under the EUFL-1.0-EUPL-1.2 (see LICENSE).
  SPDX-License-Identifier: LicenseRef-EUFL-1.0-EUPL-1.2
-->

# English → Greek (and French) glossary of the EUDI registrar

Terminology of the registrar interface (the catalogue in `pkg/i18n/locales`, the templates in `pkg/ui/templates/` and the documents in `docs/`), taken from the official Greek versions of the European texts, for the Greek translation of the interface and its review by a Greek speaker. The Greek translation has not yet been reviewed by a native speaker; the terms marked "proposed" in this glossary in particular still need that confirmation.

**194 entries: 150 official, 44 proposed (unofficial).** The same table is in `glossary-el.csv`, in the same order, for use with translation tools; there the source keeps the codes defined below and has its URL and consultation date in separate columns.

## 1. Method

- **"Official" status**: the Greek term appears as such in the cited text, as the equivalent of the English term at the same place in the English version. It is given in the nominative singular; when the text attests it only in another form (genitive, plural), the remark quotes the attested form.
- **"Proposed (unofficial)" status**: the term is absent from the official texts consulted, or it is an interface label. The source cited, if any, is the basis of the proposal (official definition, official verb, gov.gr usage), not an attestation of the label.
- **French column**: for categories A to G, the term of the official French version of the same texts, checked (unless marked "registrar's FR label" or "FR not verified"); for categories H to K, the current French label of the registrar or a working translation, except "date de naissance", "nationalité", "code postal", "pays de délivrance" and "permis de conduire sur téléphone mobile", which were checked. The status applies to the Greek only.
- **Reading**: each Greek version was read against the English version of the same act (article by article, and line by line for the Official Journal texts). No passage is quoted from memory.
- **Retrieval**: EUR-Lex refuses automated clients (empty 202 response). The texts were downloaded from the Publications Office Cellar repository (`http://publications.europa.eu/resource/celex/<CELEX>`, languages `ell`, `eng` and `fra`), which serves the same documents as EUR-Lex. The URLs given are the Greek EUR-Lex addresses of the same CELEX numbers.
- **Date consulted**: 2026-12-14 for all sources.
- **Consolidated versions**: 2025/848 was amended by Implementing Regulation (EU) 2026/1730; 2024/2977, 2979, 2980 and 2982 by Implementing Regulation (EU) 2026/1731. The Greek consolidated versions exist (as of 11.08.2026) and were used. They have no legal value: in case of doubt, the Official Journal text prevails.

### Sources (codes used in the table)

| Code | Text | CELEX | URL (EUR-Lex, Greek version) |
|---|---|---|---|
| [eIDAS] | Regulation (EU) No 910/2014 (eIDAS), consolidated version of 18.10.2024 (includes Regulation (EU) 2024/1183) | 02014R0910-20241018 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02014R0910-20241018 |
| [848c] | Implementing Regulation (EU) 2025/848 (registration of wallet-relying parties), consolidated version of 11.08.2026 (includes Implementing Regulation (EU) 2026/1730) | 02025R0848-20260811 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02025R0848-20260811 |
| [1730] | Implementing Regulation (EU) 2026/1730 amending 2025/848, text published in the OJ | 32026R1730 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32026R1730 |
| [2977c] | Implementing Regulation (EU) 2024/2977 (PID and electronic attestations of attributes), consolidated version of 11.08.2026 (includes 2026/1731) | 02024R2977-20260811 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2977-20260811 |
| [2979] | Implementing Regulation (EU) 2024/2979 (integrity and core functionalities of wallets), text published in the OJ | 32024R2979 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2979 |
| [2979c] | Implementing Regulation (EU) 2024/2979, consolidated version of 11.08.2026 (includes 2026/1731) | 02024R2979-20260811 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2979-20260811 |
| [2980] | Implementing Regulation (EU) 2024/2980 (notifications), text published in the OJ | 32024R2980 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2980 |
| [2982] | Implementing Regulation (EU) 2024/2982 (protocols and interfaces), text published in the OJ | 32024R2982 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2982 |
| [2982c] | Implementing Regulation (EU) 2024/2982, consolidated version of 11.08.2026 (includes 2026/1731) | 02024R2982-20260811 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2982-20260811 |
| [RGPD] | Regulation (EU) 2016/679 (GDPR), text published in the OJ; not in the requested list, consulted for the data protection terms | 32016R0679 | https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32016R0679 |
| [govgr] | gov.gr design system (GRNET for the Greek Ministry of Digital Governance), example pages in Greek | — | https://guide.services.gov.gr/docs/html/asking-for-address-pages.html?pattern=true |
| [govgrQ] | gov.gr design system, "questions-page" example | — | https://guide.services.gov.gr/docs/html/questions-page.html?pattern=true |

Regulation (EU) 2024/1183 (CELEX 32024R1183) was consulted for verification; it is cited through the consolidated version of eIDAS.

In the table, article points are written in the English style ("point 23a" for the Greek "23α)"; "Art. 5a" for the Greek "άρθρο 5α"). In the annexes of 848, points k), j) and i) are numbered «ια)», «ι)» and «θ)» in the Greek version.

## 2. Glossary


### A. Actors and framework

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| European Digital Identity Wallet | ευρωπαϊκό πορτοφόλι ψηφιακής ταυτότητας | portefeuille européen d'identité numérique | official | [eIDAS] Art. 3, point 42 ; Art. 5a (title) | Neuter noun ; pl. «ευρωπαϊκά πορτοφόλια ψηφιακής ταυτότητας» (title of Art. 5a) ; gen. «του ευρωπαϊκού πορτοφολιού ψηφιακής ταυτότητας» (Art. 5a, §4, d)). Lower case in running text. |
| EUDI Wallet (EU Digital Identity Wallet) | πορτοφόλι EUDI | EUDI Wallet (registrar's FR label) | official | [2982c] Annex II, point 4.3, requirement EAAP-API-GEN-01 | Variant in the same annex (point 1, Scope): «πορτοφόλι ψηφιακής ταυτότητας της ΕΕ». For the site title, prefer the full form «ευρωπαϊκό πορτοφόλι ψηφιακής ταυτότητας»; «πορτοφόλι EUDI» is suitable as a short form. |
| wallet unit | μονάδα πορτοφολιού | unité de portefeuille | official | [848c] Art. 2, point 2 | Fem. noun ; pl. «μονάδες πορτοφολιού» (Art. 2, point 1). |
| wallet provider | πάροχος πορτοφολιού | fournisseur de portefeuille | official | [848c] Art. 2, point 8 | Masc. noun (ο πάροχος) ; pl. «οι πάροχοι πορτοφολιών» (2979, Art. 7). |
| wallet user | χρήστης πορτοφολιού | utilisateur de portefeuille | official | [848c] Art. 2, point 9 | Masc. noun ; pl. «χρήστες πορτοφολιού». |
| user | χρήστης | utilisateur | official | [eIDAS] Art. 3, point 5a | Masc. noun. |
| relying party | βασιζόμενο μέρος | partie utilisatrice | official | [eIDAS] Art. 3, point 6 ; Art. 5b (title) | Neuter noun ; pl. «βασιζόμενα μέρη». Broader notion than the wallet-relying party ; use it as a short form of «βασιζόμενο σε πορτοφόλι μέρος» only if the context is unambiguous. |
| wallet-relying party (WRP) | βασιζόμενο σε πορτοφόλι μέρος | partie utilisatrice de portefeuille | official | [848c] Art. 2, point 1 | Neuter noun. Gen. sg. «βασιζόμενου σε πορτοφόλι μέρους» ; pl. «βασιζόμενα σε πορτοφόλι μέρη» ; gen. pl. «βασιζόμενων σε πορτοφόλι μερών». No Greek acronym ("WRP" does not appear in the Greek texts). Isolated variants not to be adopted: «βασιζόμενο στο πορτοφόλι μέρος» (848c, Art. 8(2)(c) and Annex II, §2(1)(b)), «βασιζόμενα σε πορτοφόλια μέρη» (2982, Art. 1, point 4 and Art. 7), «βασιζόμενα σε πορτοφόλι-μέρη» (2979, recital 9). |
| registrar (of wallet-relying parties) | φορέας καταχώρισης βασιζόμενων σε πορτοφόλι μερών ; short form: φορέας καταχώρισης | bureau d'enregistrement des parties utilisatrices de portefeuille | official | [848c] Art. 2, point 14 ; short form Art. 3(3), Art. 6 ; [2980] Art. 2, point 5 | Masc. noun ; pl. «οι φορείς καταχώρισης» (848c, Art. 6(1)). Greek does not borrow "registrar". The official FR term is "bureau d'enregistrement" (the registrar's FR label says "registrar"). |
| national register of wallet-relying parties | εθνικό μητρώο βασιζόμενων σε πορτοφόλι μερών | registre national des parties utilisatrices de portefeuille | official | [848c] Art. 2, point 10 ; Art. 3 (title «Εθνικά μητρώα») | Neuter noun ; pl. «εθνικά μητρώα». Proposed site title: «Εθνικό μητρώο βασιζόμενων σε πορτοφόλι μερών». |
| register of wallet-relying parties | μητρώο βασιζόμενων σε πορτοφόλι μερών | registre des parties utilisatrices de portefeuille | official | [2980] Art. 2, point 4 | Form without «εθνικό» used by the notifications regulation. |
| intermediary | διαμεσολαβητής | intermédiaire | official | [848c] Annex I, points 14 to 16 ; [eIDAS] Art. 5b, §10 | Masc. noun ; attested in the accusative «διαμεσολαβητή» (848c, Annex I, point 14) ; pl. «οι διαμεσολαβητές» (eIDAS, Art. 5b, §10: «Οι διαμεσολαβητές που ενεργούν για λογαριασμό των βασιζόμενων μερών»). "Acting on behalf of" = «που ενεργεί για λογαριασμό». |
| Member State | κράτος μέλος | État membre | official | [848c] Art. 3(1) | Neuter noun, no hyphen ; pl. «κράτη μέλη». |
| public sector body | φορέας του δημόσιου τομέα | organisme du secteur public | official | [eIDAS] Art. 3, point 7 ; [848c] Annex I, point 11 | Masc. noun. Indicator `isPSB`: «Φορέας του δημόσιου τομέα: ναι/όχι» (proposed label). |
| supervisory body (eIDAS) | εποπτικός φορέας | organe de contrôle | official | [eIDAS] Art. 46a(1) ; [848c] Art. 9(1) | Masc. noun ; pl. «εποπτικοί φορείς» ; "competent supervisory bodies" attested in the genitive «των αρμόδιων εποπτικών φορέων» (848c, Annex IV, point 3 g)). Not to be confused with «εποπτική αρχή» (GDPR supervisory authority). The registrar's option "supervisory body / supervising authority (art. 9(1))" must become «εποπτικός φορέας». |
| authentic source | αυθεντική πηγή | source authentique | official | [eIDAS] Art. 3, point 47 ; [848c] Art. 4(3)(c) | Fem. noun ; pl. «αυθεντικές πηγές». |
| relevant stakeholders | σχετικά ενδιαφερόμενα μέρη | parties prenantes (registrar's FR label) | official | [848c] Annex IV, point 3 g) | Attested in the accusative «στα σχετικά ενδιαφερόμενα μέρη». |

### B. Entitlements

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| entitlement | δικαίωμα | habilitation | official | [848c] Art. 4(3)(b), Art. 4(4), Annex I, point 12 | Neuter noun ; pl. «δικαιώματα» («το δικαίωμα ή τα δικαιώματα», Annex I, point 12). The official FR term is "habilitation" (the registrar's FR label says "droit"). In Greek, «δικαίωμα» is also used for fundamental rights (Art. 9(4) «θεμελιώδη δικαιώματα»): the context must resolve the ambiguity. |
| sub-entitlement | επιμέρους δικαίωμα | sous-habilitation | official | [848c] Annex I, point 13 | Attested in the plural: «πρόσθετα επιμέρους δικαιώματα». |
| Service_Provider (provider of services) | πάροχος υπηρεσιών (Service_Provider) | Service_Provider : prestataire de services | official | [848c] Annex I, point 12 a) | Greek label and code as they appear in point 12 a). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. |
| QEAA_Provider (QTSP issuing qualified EAAs) | πάροχος εγκεκριμένων ηλεκτρονικών βεβαιώσεων χαρακτηριστικών (QEAA_Provider) | QEAA_Provider : prestataire de services de confiance qualifié délivrant des attestations électroniques d'attributs qualifiées | official | [848c] Annex I, point 12 b) | Greek label and code as they appear in point 12 b). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. |
| Non_Q_EAA_Provider (TSP issuing non-qualified EAAs) | πάροχος μη εγκεκριμένων ηλεκτρονικών βεβαιώσεων χαρακτηριστικών (Non_Q_EAA_Provider) | Non_Q_EAA_Provider : prestataire de services de confiance délivrant des attestations électroniques d'attributs non qualifiées | official | [848c] Annex I, point 12 c) | Greek label and code as they appear in point 12 c). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. The registrar's current EN label ("Attestation Provider (EAA)") omits "non-qualified"; the Greek must keep «μη εγκεκριμένων». |
| PUB_EAA_Provider (provider of EAAs issued by or on behalf of a PSB responsible for an authentic source) | πάροχος ηλεκτρονικών βεβαιώσεων χαρακτηριστικών του δημόσιου τομέα (PUB_EAA_Provider) | PUB_EAA_Provider : fournisseur d'attestations électroniques d'attributs délivrées par un organisme du secteur public responsable d'une source authentique ou pour son compte | official | [848c] Annex I, point 12 d) | Greek label and code as they appear in point 12 d). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. The Greek label is a short form; the full description in the same point reads «… που εκδίδονται από ή για λογαριασμό φορέα του δημόσιου τομέα υπεύθυνου για αυθεντική πηγή». |
| PID_Provider (provider of person identification data) | πάροχος δεδομένων ταυτοποίησης προσώπου (PID_Provider) | PID_Provider : fournisseur de données d'identification personnelle | official | [848c] Annex I, point 12 e) | Greek label and code as they appear in point 12 e). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. |
| QCert_for_ESeal_Provider (QTSP issuing qualified certificates for electronic seals) | πάροχος εγκεκριμένων πιστοποιητικών για ηλεκτρονικές σφραγίδες (QCert_for_ESeal_Provider) | QCert_for_ESeal_Provider : prestataire de services de confiance qualifié délivrant des certificats qualifiés de cachet électronique | official | [848c] Annex I, point 12 f) | Greek label and code as they appear in point 12 f). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. |
| QCert_for_ESig_Provider (QTSP issuing qualified certificates for electronic signatures) | πάροχος εγκεκριμένων πιστοποιητικών για ηλεκτρονικές υπογραφές (QCert_for_ESig_Provider) | QCert_for_ESig_Provider : prestataire de services de confiance qualifié délivrant des certificats qualifiés de signature électronique | official | [848c] Annex I, point 12 g) | Greek label and code as they appear in point 12 g). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. |
| rQSigCDs_Provider (QTSP managing a remote QSCD for signatures) | πάροχος εγκεκριμένης διάταξης εξ αποστάσεως δημιουργίας ηλεκτρονικής υπογραφής (rQSigCDs_Provider) | rQSigCDs_Provider : prestataire de services de confiance qualifié fournissant des services de confiance qualifiés pour la gestion d'un dispositif de création de signature électronique qualifié à distance | official | [848c] Annex I, point 12 h) | Greek label and code as they appear in point 12 h). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. The registrar's current EN label ("Remote Qualified Sig Creation Device") denotes the device, not the provider; the official Greek denotes the provider. |
| rQSealCDs_Provider (QTSP managing a remote QSCD for seals) | πάροχος εγκεκριμένης διάταξης εξ αποστάσεως δημιουργίας ηλεκτρονικής σφραγίδας (rQSealCDs_Provider) | rQSealCDs_Provider : prestataire de services de confiance qualifié fournissant des services de confiance qualifiés pour la gestion d'un dispositif de création de cachet électronique qualifié à distance | official | [848c] Annex I, point 12 i) | Greek label and code as they appear in point 12 i). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. Same remark as for rQSigCDs_Provider. |
| ESig_ESeal_Creation_Provider (non-qualified TSP for remote creation of e-signatures or e-seals) | πάροχος δημιουργίας εξ αποστάσεως ηλεκτρονικών υπογραφών και ηλεκτρονικών σφραγίδων (ESig_ESeal_Creation_Provider) | ESig_ESeal_Creation_Provider : prestataire de services de confiance non qualifié fournissant un service de confiance non qualifié pour la création à distance de signatures électroniques ou de cachets électroniques | official | [848c] Annex I, point 12 j) | Greek label and code as they appear in point 12 j). The code stays in Latin characters (machine-readable value, TS5). The official FR text gives no short label, only the description. The Greek label says «και» (and) where the description in the same point says «ή» (or). |

### C. Registration and Annex I information

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| registration | καταχώριση | enregistrement | official | [848c] Art. 1 ; Art. 6 (title «Διαδικασίες καταχώρισης») ; [eIDAS] Art. 5b, §1 | Fem. noun ; pl. «καταχωρίσεις» ; verb «καταχωρίζω», passive «καταχωρίζεται» (eIDAS, Art. 5b, §1) ; participle «καταχωρισμένος» (attested «καταχωρισμένα», 848c, Art. 3(1)). Spelling with ι: «καταχώρηση» does not appear in any of the texts consulted (0 occurrences in 848c, 1730, 2980c and consolidated eIDAS). |
| registration process | διαδικασία καταχώρισης | processus d'enregistrement | official | [848c] Art. 6 (title, in the plural) | Fem. noun ; pl. «διαδικασίες καταχώρισης». |
| registration policy | πολιτική καταχώρισης | politique d'enregistrement | official | [848c] Art. 4 (title) ; Art. 9(2)(b) | Fem. noun ; "national registration policy" = «εθνική πολιτική καταχώρισης» (Art. 4(3)) ; "applicable registration policy" = «εφαρμοστέα πολιτική καταχώρισης» (Art. 6(2)). |
| application for registration | αίτηση καταχώρισης | demande d'enregistrement | official | [848c] Art. 6(2) | Fem. noun ; attested in the plural «τις αιτήσεις καταχώρισης». The same sentence also uses «αίτημα καταχώρισης» (neuter noun) for "response to the application". For the registrar's "demande" (submitted file), use «αίτηση». |
| applicant | αιτών | demandeur | official | [848c] Art. 6(2) | Substantivised participle: ο αιτών / η αιτούσα ; attested in the accusative «στον αιτούντα» ; pl. «οι αιτούντες». |
| response timeframe | προθεσμία | délai | official | [848c] Art. 6(2) | «εντός της προθεσμίας που ορίζεται στην εφαρμοστέα πολιτική καταχώρισης». Fem. noun. |
| without undue delay | χωρίς αδικαιολόγητη καθυστέρηση | dans les meilleurs délais | official | [848c] Art. 5(3), Art. 6(2) | — |
| supporting documentation | δικαιολογητικά έγγραφα | pièces justificatives | official | [848c] Art. 4(3)(b), Art. 6(4) | Neuter noun pl. "Any other evidence" = «κάθε άλλο αποδεικτικό στοιχείο» (Art. 4(3)(d)). |
| power of attorney | πληρεξούσιο | procuration | official | [848c] Art. 6(3)(b) | Neuter noun. "Mandate" in the broader sense is «εντολή»: eIDAS, Annex VI, «Εξουσίες και εντολές εκπροσώπησης φυσικών ή νομικών προσώπων». |
| representative | εκπρόσωπος | représentant | official | [848c] Art. 6(3)(b) | Epicene (ο/η εκπρόσωπος) ; attested in the genitive plural «των εκπροσώπων». |
| absence of an existing registration in another national register | απουσία υφιστάμενης καταχώρισης σε άλλο εθνικό μητρώο | absence d'enregistrement existant dans un autre registre national | official | [848c] Art. 6(3)(d) | — |
| pre-authorisation | προέγκριση | autorisation préalable | official | [848c] Art. 6(3a) ; [1730] Art. 1 | Fem. noun ; attested «καμία διαδικασία προέγκρισης». |
| transparency | διαφάνεια | transparence | official | [848c] Art. 6(3a) | «για λόγους διαφάνειας» (FR: "à des fins de transparence"). |
| official record | επίσημο αρχείο | système d'enregistrement officiel | official | [848c] Annex I, points 1 and 3 | Neuter noun. |
| name of the WRP (legal name) | όνομα / επωνυμία | nom (tel qu'il figure dans un système d'enregistrement officiel) | official | [848c] Annex I, point 1 ; [2977c] Annex, table 3 | «επωνυμία» (fem. noun) for a legal person ; "current legal name" = «τρέχουσα επωνυμία» (2977c, table 3). Field `legalName`: label «Επωνυμία». |
| trade name | εμπορική επωνυμία | raison sociale | official | [848c] Annex I, point 2 | The official FR text translates "trade name" as "raison sociale"; the registrar's FR label says "nom commercial". |
| user-friendly name | φιλικό προς τον χρήστη όνομα / φιλική προς τον χρήστη ονομασία | pseudonyme commode | official | [848c] Annex I, points 2 and 9 | Point 2: «φιλικό προς τον χρήστη όνομα / φιλική προς τον χρήστη επωνυμία» (WRP) ; point 9: «φιλική προς τον χρήστη ονομασία» (requested data). The official FR term ("pseudonyme commode") is unusual; the registrar's FR label says "nom lisible". |
| service name | ονομασία υπηρεσίας | nom de service | official | [848c] Annex I, point 2 | Fem. noun. |
| technical name | τεχνική ονομασία | dénomination technique | official | [848c] Annex I, point 9 | — |
| identifier | αναγνωριστικό | identifiant | official | [848c] Annex I, point 3 | Neuter noun ; pl. «αναγνωριστικά» ; "other national identifier or identifiers" = «άλλο ή άλλα εθνικά αναγνωριστικά» (point 3 h)). |
| country code (prefix) | κωδικός χώρας | code pays | official | [848c] Annex I, point 6 | For Greece, the code is «EL» (not GR), as point 6 specifies. |
| EORI number | αριθμός καταχώρισης και αναγνώρισης οικονομικών φορέων (αριθμός EORI) | numéro d'enregistrement et d'identification des opérateurs économiques (numéro EORI) | official | [848c] Annex I, point 3 a) | 2977c (table 4): «καταχώριση και αναγνώριση οικονομικών φορέων (EORI)». |
| registration number in a national business register | αριθμός καταχώρισης όπως έχει καταχωριστεί σε εθνικό μητρώο επιχειρήσεων | numéro d'immatriculation consigné dans un registre national du commerce | official | [848c] Annex I, point 3 b) | — |
| legal entity identifier (LEI) | αναγνωριστικός κωδικός νομικής οντότητας (LEI) | identifiant d'entité juridique (LEI) | official | [848c] Annex I, point 3 c) | — |
| VAT registration number | αριθμός φορολογικού μητρώου φόρου προστιθέμενης αξίας (ΦΠΑ) | numéro d'identification à la taxe sur la valeur ajoutée (TVA) | official | [848c] Annex I, point 3 d) ; [2977c] Annex, table 4 | Attested short form: «αριθμός φορολογικού μητρώου ΦΠΑ» (2977c, table 4). |
| excise number | αριθμός ειδικού φόρου κατανάλωσης | numéro d'accise | official | [848c] Annex I, point 3 e) | — |
| tax reference number | αριθμός φορολογικού μητρώου | numéro de référence fiscal | official | [848c] Annex I, point 3 f) | — |
| European unique identifier (EUID) | ευρωπαϊκός μοναδικός ταυτοποιητής (EUID) | identifiant unique européen (EUID) | official | [848c] Annex I, point 3 g) | Variant: «ευρωπαϊκός μοναδικός αναγνωριστικός κωδικός» (2977c, table 4). Use the form from 848. |
| physical address | φυσική διεύθυνση | adresse physique | official | [848c] Annex I, point 4 | Fem. noun. Never published (848c, Annex II, §2(1)(c)). |
| URL of the WRP | ομοιόμορφος εντοπιστής πόρων (URL) | URL | official | [848c] Annex I, point 5 | In the interface, "URL" is sufficient; the text uses the masculine («τον URL», Annex V, point 3 j)). |
| contact information | στοιχεία επικοινωνίας | coordonnées de contact | official | [848c] Annex I, point 7 | Neuter noun pl. |
| support website (helpdesk and support) | ιστότοπος … για θέματα σχετικά με την παροχή υπηρεσίας υποστήριξης και εξυπηρέτησης | site web permettant de contacter la partie utilisatrice de portefeuille pour les questions relatives à la fourniture de services d'assistance et d'appui | official | [848c] Annex I, point 7 a) | Proposed short label: «Ιστότοπος υποστήριξης». |
| phone number | αριθμός τηλεφώνου | numéro de téléphone | official | [848c] Annex I, point 7 b) | — |
| email address | διεύθυνση ηλεκτρονικού ταχυδρομείου | adresse électronique | official | [848c] Annex I, point 7 c) ; [2977c] Annex, table 2 | Fem. noun. |
| description of the type of services | περιγραφή του είδους υπηρεσιών | description du type de services | official | [848c] Annex I, point 8 | — |
| intended use | προβλεπόμενη χρήση | utilisation prévue | official | [848c] Art. 2, point 15 ; Art. 8(2)(b) ; Annex I, points 9 and 10 | Fem. noun ; pl. «προβλεπόμενες χρήσεις». The registrar's FR label says "usage (déclaré)": in Greek, keep «προβλεπόμενη χρήση». |
| description of the intended use (TS5 `purpose`) | περιγραφή της προβλεπόμενης χρήσης | description de l'utilisation prévue | official | [848c] Annex I, point 10 | For the short label "Purpose / Finalité", see «σκοπός» (category G). |
| attestation | βεβαίωση | attestation | official | [848c] Annex I, point 9 ; [eIDAS] Art. 3, point 44 | Fem. noun ; pl. «βεβαιώσεις». |
| attribute | χαρακτηριστικό | attribut | official | [eIDAS] Art. 3, point 43 ; [848c] Art. 9(2)(c) | Neuter noun ; pl. «χαρακτηριστικά». The same word also means "feature" (2979, recital 8: «Τα χαρακτηριστικά αυτά» = "These features"): avoid that use in the interface. |
| attestation type | είδος βεβαίωσης | type d'attestation | official | [848c] Annex I, point 9 | — |
| requested data | ζητούμενα δεδομένα | données demandées (registrar's FR label) | proposed (unofficial) | [848c] Annex I, point 9 ; [2982c] Annex II, point 1 | Proposed, not official as a label. Basis: 848c «τα δεδομένα … που προτίθεται να ζητήσει»; 2982c «τα ζητούμενα δεδομένα EAAP/PID». Likewise «ζητούμενη βεβαίωση», «ζητούμενο χαρακτηριστικό». |
| machine-readable | μηχαναγνώσιμος | lisible par la machine | official | [848c] Annex I, point 9 | Attested «σε μηχαναγνώσιμο μορφότυπο». |
| human-readable | αναγνώσιμος από τον άνθρωπο | lisible par l'être humain | official | [848c] Art. 3(4) | Attested «σε μορφή αναγνώσιμη από τον άνθρωπο». |
| application programming interface (API) | διεπαφή προγραμματισμού εφαρμογών (API) | interface de programmation d'application (API) | official | [848c] Art. 3(5) | Attested in the genitive «ενιαίας κοινής διεπαφής προγραμματισμού εφαρμογών (στο εξής: API)». «API» is feminine in Greek: «Η ενιαία κοινή API» (Annex II, §2). |
| national website | εθνικός ιστότοπος | site web national | official | [848c] Art. 3(5) | Attested in the genitive «μέσω εθνικού ιστοτόπου». |

### D. Certificates and trust

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| wallet-relying party access certificate (WRPAC) | πιστοποιητικό πρόσβασης βασιζόμενου σε πορτοφόλι μέρους | certificat d'accès de partie utilisatrice de portefeuille | official | [848c] Art. 2, point 12 ; Art. 7 (title, plural) | Neuter noun ; pl. «πιστοποιητικά πρόσβασης βασιζόμενων σε πορτοφόλι μερών». The acronym WRPAC does not appear in the Greek texts. Proposed short interface form: «πιστοποιητικό πρόσβασης». |
| provider of wallet-relying party access certificates | πάροχος πιστοποιητικών πρόσβασης βασιζόμενων σε πορτοφόλι μερών | fournisseur de certificats d'accès de partie utilisatrice de portefeuille | official | [848c] Art. 2, point 11 | Variant: «πάροχος πιστοποιητικών πρόσβασης βασιζόμενου σε πορτοφόλι μέρους» (2979, Art. 2, point 15). Use the form of the 848. |
| wallet-relying party registration certificate (WRPRC) | πιστοποιητικό καταχώρισης βασιζόμενων σε πορτοφόλι μερών | certificat d'enregistrement de partie utilisatrice de portefeuille | official | [848c] Art. 2, point 15 ; Art. 8(3) | Neuter noun. The definition puts the complement in the genitive plural, unlike the access certificate; the singular «πιστοποιητικού καταχώρισης βασιζόμενου σε πορτοφόλι μέρους» also appears (Annex V, point 3 c)). Attested short form: «πιστοποιητικά καταχώρισης» (Art. 8(2)(c)). The acronym WRPRC does not appear. |
| provider of wallet-relying party registration certificates | πάροχος πιστοποιητικών καταχώρισης βασιζόμενων σε πορτοφόλι μερών | fournisseur de certificats d'enregistrement de partie utilisatrice de portefeuille | official | [848c] Art. 2, point 16 | — |
| certificate authority | αρχή πιστοποίησης | autorité de certification | official | [848c] Art. 7(1), Art. 8(1) | Fem. noun. |
| certificate policy | πολιτική πιστοποίησης | politique en matière de certificats | official | [848c] Art. 7(3) ; Annex IV, point 3 | Pl. «πολιτικές πιστοποίησης». |
| certificate practice statement | δήλωση ως προς την πρακτική πιστοποίησης | énoncé des pratiques de certification | official | [848c] Art. 7(3) ; Annex IV, point 2 | Pl. «δηλώσεις ως προς την πρακτική πιστοποίησης». |
| public key infrastructure | υποδομή δημόσιου κλειδιού | infrastructure à clé publique | official | [848c] Annex IV, point 3 a) | Attested in the genitive plural «των υποδομών δημόσιου κλειδιού». |
| certification path | διαδρομή πιστοποίησης | chemin de certification | official | [848c] Annex IV, point 3 a) | — |
| trust anchor | άγκυρα εμπιστοσύνης | ancre de confiance | official | [848c] Annex IV, point 3 a) and k) | Fem. noun ; attested «την αναμενόμενη άγκυρα εμπιστοσύνης» (point k) is numbered «ια)» in the Greek version). |
| trust chain | αλυσίδα εμπιστοσύνης | chaîne de confiance | official | [848c] Annex V, point 3 j) | Point j) is numbered «ι)» in the Greek version. |
| validity or revocation status | καθεστώς ισχύος ή ανάκλησης | statut de validité ou de révocation | official | [848c] Annex IV, point 3 i) | Point i) is numbered «θ)» in the Greek version. |
| validity period | περίοδος ισχύος | période de validité | official | [848c] Annex IV, point 5 | Attested in the genitive «πέραν της περιόδου ισχύος». |
| revocation request | αίτημα ανάκλησης | demande de révocation | official | [848c] Annex IV, point 3 h) | Neuter noun ; attested in the genitive «του αιτήματος ανάκλησης». |
| re-issue | επανέκδοση | délivrer à nouveau | official | [848c] Annex V, point 3 d) | Fem. noun. |
| status list (token status list) | κατάλογος καθεστώτος | liste d'états | official | [2979c] Annex II, requirement EAA-6.2.10.1-01.2 | Masc. noun ; attested in the genitive «του μηχανισμού καταλόγου καθεστώτος». « Attestation status list »: «καταλόγου καθεστώτος βεβαίωσης» (genitive, 2979c, Annex II, EAA-6.2.10.1-01). |
| certificate revocation list (CRL) | κατάλογος ανακληθέντων πιστοποιητικών (CRL) | liste de révocation de certificats (CRL) (registrar's FR label) | proposed (unofficial) | [2979c] Annex II, EAA-6.2.10.1-01 and -05 | Proposed, not official. Basis: «καταλόγου ανάκλησης βεβαίωσης» (attestation revocation list, in the genitive) and «ανακληθέντα MSO» (2979c). Possible variant: «κατάλογος ανάκλησης πιστοποιητικών». |
| private key / public key | ιδιωτικό κλειδί / δημόσιο κλειδί | clé privée / clé publique | official | [2977c] Annex, point 4.1 | Neuter noun. |
| key pair | ζεύγος κλειδιών | paire de clés (registrar's FR label) | proposed (unofficial) | — | Proposed, not official: absent from the texts consulted. |
| list of trusted entities (LoTE) | κατάλογος οντοτήτων εμπιστοσύνης (LoTE) | liste d'entités de confiance (LoTE) (registrar's FR label) | proposed (unofficial) | — | Proposed, not official: ETSI concept (TS 119 602) absent from the texts consulted; formed by analogy with «κατάλογος εμπιστοσύνης». To be validated by the reviewer. |

### E. Identification data, attestations and trust services

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| person identification data (PID) | δεδομένα ταυτοποίησης προσώπου | données d'identification personnelle | official | [eIDAS] Art. 3, point 3 | Neuter noun pl. (always plural). The acronym « PID » is kept in Latin characters (2982c, Annex II, point 1: «(στο εξής: PID)»). The registrar's current FR label (« Identifiant Personnel EUDI ») is not the official term. |
| provider of person identification data | πάροχος δεδομένων ταυτοποίησης προσώπου | fournisseur de données d'identification personnelle | official | [848c] Art. 2, point 13 ; [2979] Art. 2, point 4 | — |
| list of providers of person identification data | κατάλογος παρόχων δεδομένων ταυτοποίησης προσώπου | liste des fournisseurs de données d'identification personnelle | official | [848c] Annex III, point 3 | Published by the Commission; attested in the accusative «στον κατάλογο παρόχων δεδομένων ταυτοποίησης προσώπου». |
| electronic attestation of attributes (EAA) | ηλεκτρονική βεβαίωση χαρακτηριστικών | attestation électronique d'attributs | official | [eIDAS] Art. 3, point 44 | Fem. noun ; pl. «ηλεκτρονικές βεβαιώσεις χαρακτηριστικών». The acronym « EAA » is kept in Latin in 2979c, Annex II. |
| qualified electronic attestation of attributes (QEAA) | εγκεκριμένη ηλεκτρονική βεβαίωση χαρακτηριστικών | attestation électronique d'attributs qualifiée | official | [eIDAS] Art. 3, point 45 | The acronym « QEAA » does not appear in the Greek texts. |
| non-qualified electronic attestation of attributes | μη εγκεκριμένη ηλεκτρονική βεβαίωση χαρακτηριστικών | attestation électronique d'attributs non qualifiée | official | [848c] Annex I, point 12 c) | Attested in the plural «μη εγκεκριμένες ηλεκτρονικές βεβαιώσεις χαρακτηριστικών». |
| EAA issued by or on behalf of a public sector body responsible for an authentic source (PuB-EAA) | ηλεκτρονική βεβαίωση χαρακτηριστικών εκδιδόμενη από ή για λογαριασμό φορέα του δημόσιου τομέα υπεύθυνου για αυθεντική πηγή | attestation électronique d'attributs délivrée par un organisme du secteur public responsable d'une source authentique ou pour son compte | official | [eIDAS] Art. 3, point 46 ; [2979c] Annex II (section title) | The acronym « PuB-EAA » is kept in Latin (2979c: «… (στο εξής: PuB-EAA)»). The corresponding list is published by the Commission (848c, Annex III, point 4). |
| trust service | υπηρεσία εμπιστοσύνης | service de confiance | official | [eIDAS] Art. 3, point 16 | Fem. noun ; pl. «υπηρεσίες εμπιστοσύνης». |
| qualified trust service | εγκεκριμένη υπηρεσία εμπιστοσύνης | service de confiance qualifié | official | [eIDAS] Art. 3, point 17 | — |
| trust service provider | πάροχος υπηρεσιών εμπιστοσύνης | prestataire de services de confiance | official | [eIDAS] Art. 3, point 19 | — |
| qualified trust service provider (QTSP) | εγκεκριμένος πάροχος υπηρεσιών εμπιστοσύνης | prestataire de services de confiance qualifié | official | [eIDAS] Art. 3, point 20 | « Qualified » = «εγκεκριμένος» consistently (a single isolated occurrence of «αναγνωρισμένο πάροχο», eIDAS, Art. 3, point 39). Consequence for the interface: do not use «εγκεκριμένη» for a request that is « accepted ». |
| non-qualified trust service provider | μη εγκεκριμένος πάροχος υπηρεσιών εμπιστοσύνης | prestataire de services de confiance non qualifié | official | [848c] Annex III, point 2 | Attested in the accusative plural «τους μη εγκεκριμένους παρόχους υπηρεσιών εμπιστοσύνης». |
| qualified certificate for electronic signature | εγκεκριμένο πιστοποιητικό ηλεκτρονικής υπογραφής | certificat qualifié de signature électronique | official | [eIDAS] Art. 3, point 15 | The 848c (Annex I, point 12 g)) has «εγκεκριμένα πιστοποιητικά για ηλεκτρονικές υπογραφές». |
| qualified certificate for electronic seal | εγκεκριμένο πιστοποιητικό ηλεκτρονικής σφραγίδας | certificat qualifié de cachet électronique | official | [eIDAS] Art. 3, point 30 | The 848c (Annex I, point 12 f)) has «εγκεκριμένα πιστοποιητικά για ηλεκτρονικές σφραγίδες». |
| remote qualified electronic signature creation device | εγκεκριμένη διάταξη εξ αποστάσεως δημιουργίας ηλεκτρονικής υπογραφής | dispositif de création de signature électronique qualifié à distance | official | [eIDAS] Art. 3, point 23a | Fem. noun. |
| remote qualified electronic seal creation device | εγκεκριμένη διάταξη εξ αποστάσεως δημιουργίας ηλεκτρονικής σφραγίδας | dispositif de création de cachet électronique qualifié à distance | official | [eIDAS] Art. 3, point 23b | — |
| electronic signature / electronic seal | ηλεκτρονική υπογραφή / ηλεκτρονική σφραγίδα | signature électronique / cachet électronique | official | [eIDAS] Art. 3, points 10 and 25 | Fem. noun. |
| trusted list | κατάλογος εμπιστοσύνης | liste de confiance | official | [eIDAS] Art. 22 (title «Κατάλογοι εμπιστοσύνης») ; [848c] Annex III, point 1 | Masc. noun ; « national trusted lists » = «εθνικοί κατάλογοι εμπιστοσύνης» (848c, Annex III). |
| validation | επικύρωση | validation | official | [eIDAS] Art. 3, point 41 | Fem. noun. |

### F. Suspension, cancellation, revocation, redress

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| suspension (of a registration) | αναστολή | suspension | official | [848c] Art. 9 (title «Αναστολή και ακύρωση της καταχώρισης») | Fem. noun ; verb «αναστέλλω» ; « suspended » = «έχει ανασταλεί» (Art. 9(6)). |
| cancellation (of a registration) ; deregistration | ακύρωση (της καταχώρισης) | annulation (de l'enregistrement) | official | [848c] Art. 9 (title) ; Art. 6(7) | Fem. noun ; verb «ακυρώνω» ; « cancelled » = «έχει ακυρωθεί» (Art. 9(6)). Deregistration requested by the WRP is a request for «ακύρωση της εν λόγω καταχώρισης» (Art. 6(7)): there is no distinct term for « deregistration ». |
| lifting of the suspension | άρση της αναστολής | levée de la suspension (registrar's FR label) | proposed (unofficial) | — | Proposed, not official: absent from the texts consulted. |
| revocation (of a certificate) | ανάκληση | révocation | official | [848c] Art. 9(6) ; Annex IV, point 3 d) and g) | Fem. noun ; verb «ανακαλώ» (Art. 9(6) «ανακαλούν»). Reserved for certificates and attestations; for the registration of an organisation, use «ακύρωση». |
| proportionality assessment | αξιολόγηση αναλογικότητας | évaluation de la proportionnalité | official | [848c] Art. 9(4) | Fem. noun. |
| fundamental rights | θεμελιώδη δικαιώματα | droits fondamentaux | official | [848c] Art. 9(4) | Criterion of the proportionality assessment. |
| severity of the disruption | σοβαρότητα της διαταραχής | gravité des perturbations | official | [848c] Art. 9(4) | — |
| prior notice | προηγούμενη ειδοποίηση | préavis | official | [848c] Art. 9(4) | «με ή χωρίς προηγούμενη ειδοποίηση του θιγόμενου βασιζόμενου σε πορτοφόλι μέρους» ; « affected » = «θιγόμενος». |
| notification (of the suspension or cancellation) | κοινοποίηση | notification | official | [848c] Art. 9(5) | Fem. noun ; « reasons » = «λόγοι» («τους λόγους της αναστολής ή της ακύρωσης»). |
| inaccurate, out of date or misleading information | ανακριβείς, παρωχημένες ή παραπλανητικές πληροφορίες | informations inexactes, obsolètes ou trompeuses | official | [848c] Art. 9(2)(a) | — |
| redress mechanism | μηχανισμός έννομης προστασίας | mécanisme de recours | official | [848c] Art. 4(3)(f) | Masc. noun ; attested in the accusative «τον μηχανισμό έννομης προστασίας». |
| means of redress or appeal | μέσα έννομης προστασίας ή προσφυγής | voies de recours | official | [848c] Art. 9(5) | Attested «τα διαθέσιμα μέσα έννομης προστασίας ή προσφυγής». « Recourse » on its own = «προσφυγή» (fem. noun). The registrar's « voies de recours » → «μέσα έννομης προστασίας». |
| report (a relying party to the data protection authority) | καταγγέλλω | signaler | official | [eIDAS] Art. 5a, §4, d), iii) ; [2982] Art. 7 (title) | eIDAS: «να καταγγέλλει εύκολα βασιζόμενο μέρος στην αρμόδια εθνική αρχή προστασίας δεδομένων»; the 2982 uses «αναφορά» (« reporting »). The noun «καταγγελία» is not attested in these texts (proposed). Button « Report an abuse to the DPA »: «Καταγγελία στην αρχή προστασίας δεδομένων» (proposal). |

### G. Data protection

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| personal data | δεδομένα προσωπικού χαρακτήρα | données à caractère personnel | official | [eIDAS] Art. 3, point 54 ; [RGPD] Art. 4, point 1 | Neuter noun pl. |
| controller | υπεύθυνος επεξεργασίας | responsable du traitement | official | [RGPD] Art. 4, point 7 | Masc. noun ; outside the eIDAS texts consulted (the term does not appear there). Not to be confused with «υπεύθυνος προστασίας δεδομένων» (DPO). |
| processor | εκτελών την επεξεργασία | sous-traitant | official | [RGPD] Art. 4, point 8 | Substantivised participle. |
| processing | επεξεργασία | traitement | official | [RGPD] Art. 4, point 2 | Fem. noun. |
| data subject | υποκείμενο των δεδομένων | personne concernée | official | [RGPD] Art. 4, point 1 | Neuter noun. |
| data protection officer (DPO) | υπεύθυνος προστασίας δεδομένων | délégué à la protection des données | official | [RGPD] Art. 37 (title) | Masc. noun. |
| supervisory authority (GDPR) | εποπτική αρχή | autorité de contrôle | official | [RGPD] Art. 4, point 21 ; [2982] Art. 1, point 4 ; Art. 7 | Fem. noun ; pl. «εποπτικές αρχές». This is the concept behind the registrar's `supervisoryAuthority` field (DPA). Label « Competent Supervisory Authority (DPA) »: «Αρμόδια εποπτική αρχή (αρχή προστασίας δεδομένων)» (proposal). |
| data protection authority (DPA) | αρχή προστασίας δεδομένων | autorité chargée de la protection des données | official | [848c] Annex IV, point 3 g) ; [eIDAS] Art. 5a, §4, d), iii) | Attested «των αρχών προστασίας δεδομένων» (848c) and «αρμόδια εθνική αρχή προστασίας δεδομένων» (eIDAS). Proper name of the Greek authority: «Αρχή Προστασίας Δεδομένων Προσωπικού Χαρακτήρα» (site www.dpa.gr, consulted on 2026-12-14). |
| privacy policy | πολιτική προστασίας της ιδιωτικής ζωής | politique en matière de protection de la vie privée | official | [848c] Art. 8(2)(g) ; Annex V, point 3 j) | Fem. noun. |
| general access policy | γενική πολιτική πρόσβασης | politique d'accès générale | official | [848c] Art. 8(2)(c) ; Annex V, point 3 j) ; [1730] Art. 1 | Added by 2026/1730. The registrar's « Access Policy » page: «Γενική πολιτική πρόσβασης». |
| purpose | σκοπός | finalité | official | [RGPD] Art. 5(1)(b) («περιορισμός του σκοπού») ; Art. 4, point 7 | Masc. noun. Can serve as a short label for the `purpose` field; the 848 speaks of «περιγραφή της προβλεπόμενης χρήσης» (cat. C). |
| right of access by the data subject | δικαίωμα πρόσβασης του υποκειμένου των δεδομένων | droit d'accès de la personne concernée | official | [RGPD] Art. 15 (title) | — |
| right to rectification | δικαίωμα διόρθωσης | droit de rectification | official | [RGPD] Art. 16 (title) | — |
| right to erasure | δικαίωμα διαγραφής | droit à l'effacement | official | [RGPD] Art. 17 (title) | « Right to be forgotten » = «δικαίωμα στη λήθη». Erasure request addressed to a relying party: «να ζητεί … τη διαγραφή δεδομένων προσωπικού χαρακτήρα» (eIDAS, Art. 5a, §4, d), ii)). |
| right to restriction of processing | δικαίωμα περιορισμού της επεξεργασίας | droit à la limitation du traitement | official | [RGPD] Art. 18 (title) | — |

### H. Request statuses

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| draft | Πρόχειρο | Brouillon | proposed (unofficial) | — | Proposed, not official. Neuter noun, invariable. Option: «Σε σύνταξη». |
| submitted | Υποβλήθηκε | Soumise | proposed (unofficial) | [848c] Art. 6(3)(b) (verb «υποβάλλεται») | Proposed, not official. Verbal form, no gender agreement. Option agreeing with «αίτηση»: «Υποβληθείσα». |
| automatic checks (AUTO_CHECKS) | Αυτοματοποιημένοι έλεγχοι | Contrôles automatiques | proposed (unofficial) | [848c] Art. 6(3) («με αυτοματοποιημένο τρόπο») | Proposed, not official. The text says «αυτοματοποιημένος» (automated) rather than «αυτόματος». |
| automatically rejected (AUTO_REJECTED) | Απορρίφθηκε (αυτοματοποιημένος έλεγχος) | Rejetée (contrôle automatique) | proposed (unofficial) | [848c] Art. 6(6) («απορρίπτει») | Proposed, not official. |
| under review | Υπό εξέταση | En instruction | proposed (unofficial) | [848c] Art. 6(2) («διεκπεραιώνουν τις αιτήσεις») | Proposed, not official. Option: «Σε επεξεργασία». |
| additional information requested | Ζητήθηκαν συμπληρωματικά στοιχεία | Complément demandé | proposed (unofficial) | [848c] Art. 4(3)(b) and (d) | Proposed, not official. Basis: «δικαιολογητικά έγγραφα», «κάθε άλλο αποδεικτικό στοιχείο». Shorter option: «Εκκρεμούν συμπληρωματικά στοιχεία». |
| accepted | Έγινε δεκτή | Acceptée | proposed (unofficial) | — | Proposed, not official. Do not use «Εγκρίθηκε» / «εγκεκριμένη»: in the Greek eIDAS, «εγκεκριμένος» means "qualified". Feminine agreement with «αίτηση». |
| applied | Εφαρμόστηκε | Appliquée | proposed (unofficial) | — | Proposed, not official. More expressive option for the declarant: «Ολοκληρώθηκε» (register updated and certificates issued). |
| rejected | Απορρίφθηκε | Refusée | proposed (unofficial) | [848c] Art. 6(6) («απορρίπτει την καταχώριση») | Proposed, not official (verbal form of the official term). |
| abandoned | Εγκαταλείφθηκε | Abandonnée | proposed (unofficial) | — | Proposed, not official; delicate term. Options: «Αποσύρθηκε» (withdrawal by the declarant) or «Αρχειοθετήθηκε» (closure by the operator: duplicate, test). The status covers both cases. |

### I. Organisation and certificate statuses

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| registered (organisation) | Καταχωρισμένο | Enregistrée | official | [848c] Art. 3(1) («καταχωρισμένα βασιζόμενα σε πορτοφόλι μέρη») | Official participle, agreeing with the neuter (μέρος). If agreeing with «καταχώριση»: «Ενεργή καταχώριση» (proposal). |
| active (organisation or service) | Ενεργό | Actif | proposed (unofficial) | — | Proposed, not official. The regulation speaks of «έγκυρη καταχώριση» (Annex IV, point 3 c)); «Ενεργό» is the interface equivalent. |
| suspended (organisation) | Σε αναστολή | Suspendu | proposed (unofficial) | [848c] Art. 9(6) («έχει ανασταλεί») | Proposed, not official. Invariable phrase, avoids agreement. Option: «Ανεσταλμένο». |
| cancelled (organisation) | Ακυρωμένο | Annulé | proposed (unofficial) | [848c] Art. 9(6) («έχει ακυρωθεί») | Proposed, not official. Option agreeing with «καταχώριση» (registration): «Ακυρωμένη καταχώριση». In the catalogue, `common.status_revoked` is "Cancelled" in EN and "Annulé" in FR: for the organisation, the Greek must say «ακύρωση», never «ανάκληση». |
| valid (certificate) | Έγκυρο | Valide | official | [848c] Annex V, point 3 c) («είναι έγκυρο») | Neuter (πιστοποιητικό). |
| expiring soon (certificate) | Λήγει σύντομα | Expire bientôt | proposed (unofficial) | — | Proposed, not official. |
| expired (certificate) | Έληξε | Expiré | proposed (unofficial) | [2982c] Annex II, requirement WRP-VALIDATION-02 («έχει λήξει») | Proposed, not official (verbal form from the text). Option: «Ληγμένο». |
| revoked (certificate) | Ανακλήθηκε | Révoqué | proposed (unofficial) | [2982c] Annex II, requirement WRP-VALIDATION-02 («ανακληθεί») ; [848c] Art. 9(6) | Proposed, not official (verbal form of the official term). Reserved for certificates. |

### J. Registrar-specific roles and labels

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| declarant (WRP representative user) | Εκπρόσωπος βασιζόμενου μέρους | Déclarant | proposed (unofficial) | [848c] Art. 6(3)(b) («εκπρόσωποι») ; Art. 6(2) («αιτών») | Proposed, not official; delicate term. Options: «Αιτών» (centred on the application, official in 848c Art. 6(2)); «Δηλών» (calque, not recommended). The role also covers certificate management, hence the preference for «Εκπρόσωπος». |
| operator (registrar case officer) | Χειριστής | Opérateur | proposed (unofficial) | — | Proposed, not official; delicate term. Options: «Υπάλληλος του φορέα καταχώρισης», «Εξεταστής αιτήσεων». |
| administrator | Διαχειριστής | Administrateur | proposed (unofficial) | — | Proposed, not official. |
| services directory | Κατάλογος υπηρεσιών | Annuaire des services | proposed (unofficial) | — | Proposed, not official. |
| search (button) | Αναζήτηση | Rechercher | proposed (unofficial) | [govgr] button of the example page | Proposed, not official in the EUR-Lex sense; usage of the Greek government design system. |
| continue / back (buttons) | Συνέχεια / Πίσω | Continuer / Retour | proposed (unofficial) | [govgrQ] buttons of the example page | Proposed, not official in the EUR-Lex sense; gov.gr usage (the "Questions pages" page asks for "Continue, not Next"). |

### K. PID attributes and attestation types

| English term | Greek term | French term | Status | Source | Remark |
|---|---|---|---|---|---|
| family_name | επώνυμο | nom de famille | official | [2977c] Annex, table 1 | Definition: «Τρέχον/-τα επώνυμο/-α του χρήστη…». Label: «Επώνυμο». |
| given_name | όνομα / ονόματα | prénom(s) | official | [2977c] Annex, table 1 | Definition: «Τρέχον/-τα όνομα/ονόματα, συμπεριλαμβανομένου του/των μεσαίου/-ων ονόματος/ονομάτων…». Label: «Όνομα/Ονόματα» or «Όνομα». |
| birth_date (SD-JWT VC : birthdate) | ημερομηνία γέννησης | date de naissance | official | [2977c] Annex, table 1 and the following note ; table 7 (encoding « birthdate ») | Definition: «Ημέρα, μήνας και έτος γέννησης…»; the exact term appears in the note «Όταν δεν είναι γνωστή η ημερομηνία γέννησης». The registrar's `birth_date` and `birthdate` keys have the same label. |
| birth_place | τόπος γέννησης | lieu de naissance | proposed (unofficial) | [2977c] Annex, table 1 | Proposed, not official as a label; derived from the definition («… όπου γεννήθηκε ο χρήστης»). |
| nationality | ιθαγένεια | nationalité | official | [2977c] Annex, table 1 ; [eIDAS] Annex VI | Definition: «… αντιπροσωπεύουν την ιθαγένεια του χρήστη». eIDAS, Annex VI: «Ιθαγένεια ή υπηκοότητα». Values «QU» (unknown) and «QS» (stateless). |
| portrait | πορτρέτο | portrait | official | [2977c] Annex, table 1 (notes) | «την προσθήκη του πορτρέτου»; the definition speaks of «εικόνα προσώπου». |
| sex | φύλο | sexe | proposed (unofficial) | [2977c] Annex, table 2 ; [eIDAS] Annex VI | Proposed, not official for "sex": the definition does not name the attribute; «Φύλο» translates "Gender" in eIDAS, Annex VI. Official values: 0 = άγνωστο, 1 = αρσενικό, 2 = θηλυκό, 3 = άλλο, 4 = ίντερσεξ, 5 = φυλοδιαφορετικό, 6 = ανοικτό, 9 = άνευ αντικειμένου. |
| resident_address | διεύθυνση διαμονής | adresse de résidence | proposed (unofficial) | [2977c] Annex, table 2 | Proposed, not official as a label; definition: «Η πλήρης διεύθυνση του τόπου τρέχουσας διαμονής…». |
| resident_country | χώρα διαμονής | pays de résidence | proposed (unofficial) | [2977c] Annex, table 2 ; [govgrQ] title of the question | Proposed, not official as a label; definition: «Η χώρα τρέχουσας διαμονής…». gov.gr uses «η χώρα της διαμονής σας». |
| resident_city | πόλη διαμονής | ville de résidence | proposed (unofficial) | [2977c] Annex, table 2 | Proposed, not official; definition: «Ο δήμος, η πόλη, η κωμόπολη ή το χωριό τρέχουσας διαμονής…». More exact option: «Δήμος/πόλη διαμονής». |
| resident_postal_code | ταχυδρομικός κώδικας | code postal | official | [2977c] Annex, table 2 ; [govgr] field label | Same label in the gov.gr design system («Ταχυδρομικός κώδικας»). |
| resident_street | οδός και αριθμός | rue et numéro | proposed (unofficial) | [2977c] Annex, table 2 | Proposed, not official; definition: «Το όνομα της οδού … συμπεριλαμβανομένων του αριθμού της οικίας…». |
| personal_administrative_number | προσωπικός διοικητικός αριθμός | numéro administratif personnel | official | [2977c] Annex, table 2 | Attested in the genitive plural «των προσωπικών διοικητικών αριθμών». FR not verified. |
| family_name_birth | επώνυμο κατά τη γέννηση | nom de naissance | proposed (unofficial) | [2977c] Annex, table 2 | Proposed, not official; definition: «Επώνυμο/-α … κατά τον χρόνο γέννησης». |
| given_name_birth | όνομα κατά τη γέννηση | prénom(s) de naissance | proposed (unofficial) | [2977c] Annex, table 2 | Proposed, not official; definition: «Όνομα/Ονόματα … κατά τον χρόνο γέννησης». |
| email_address | διεύθυνση ηλεκτρονικού ταχυδρομείου | adresse électronique | official | [2977c] Annex, table 2 | — |
| mobile_phone_number | αριθμός κινητού τηλεφώνου | numéro de téléphone mobile | official | [2977c] Annex, table 2 | — |
| issuing_authority | αρχή έκδοσης | autorité de délivrance | proposed (unofficial) | [2977c] Annex, table 5 | Proposed, not official; definition: «Ονομασία της διοικητικής αρχής που εξέδωσε…». |
| issuing_country | χώρα έκδοσης | pays de délivrance | official | [2977c] Annex, table 5 (definition of issuing_jurisdiction) | Attested term: «την τιμή για τη χώρα έκδοσης». Official FR: "pays de délivrance". |
| issuing_jurisdiction | δικαιοδοσία έκδοσης | juridiction de délivrance | proposed (unofficial) | [2977c] Annex, table 5 | Proposed, not official; definition: «… της δικαιοδοσίας που εξέδωσε…». |
| expiry_date | ημερομηνία λήξης | date d'expiration | proposed (unofficial) | [2977c] Annex, table 5 | Proposed, not official; definition: «Ημερομηνία … κατά την οποία θα λήξει η περίοδος διοικητικής ισχύος…». |
| issuance_date | ημερομηνία έκδοσης | date de délivrance | proposed (unofficial) | [2977c] Annex, table 5 | Proposed, not official; definition: «… έναρξης της περιόδου διοικητικής ισχύος…». |
| document_number | αριθμός εγγράφου | numéro de document | proposed (unofficial) | [2977c] Annex, table 5 | Proposed, not official; definition: «Αριθμός για τα δεδομένα ταυτοποίησης προσώπου…». |
| age_over_18 | ηλικία άνω των 18 ετών | âge supérieur à 18 ans | proposed (unofficial) | [eIDAS] Annex VI («Ηλικία») | Proposed, not official: attribute absent from the consolidated 2977 (ARF). Prefer «ηλικία άνω των 18 ετών» to «ενήλικος»: the attribute attests an age threshold, not majority. |
| age_over_21 | ηλικία άνω των 21 ετών | âge supérieur à 21 ans | proposed (unofficial) | — | Proposed, not official (same remark). |
| driving_privileges (mDL) | κατηγορίες άδειας οδήγησης | catégories du permis de conduire | proposed (unofficial) | [2982c] Annex II, reference [16] («άδεια οδήγησης») | Proposed, not official as a label; «άδεια οδήγησης» is official. |
| national_id_number | αριθμός εθνικής ταυτότητας | numéro d'identité national | proposed (unofficial) | — | Proposed, not official; attribute absent from 2977. The Greek reviewer must check national usage; the closest official PID attribute is «προσωπικός διοικητικός αριθμός». |
| mobile driving licence (mDL) | ψηφιακή άδεια οδήγησης (mDL) | permis de conduire sur téléphone mobile (mDL) | official | [2982c] Annex II, reference [16] (title of ISO/IEC 18013-7) | «Πρόσθετες λειτουργίες ψηφιακής άδειας οδήγησης (mDL)». |
| PID credential type (urn:eu.europa.ec.eudi:pid:1) | δεδομένα ταυτοποίησης προσώπου (PID) | données d'identification personnelle (PID) | official | [eIDAS] Art. 3, point 3 ; [2982c] Annex II, point 1 | Attestation label in the directory. |

## 3. Style Notes for the Greek Interface

### 3.1 Form of address: polite plural

- Greek online administration addresses the user in the **2nd person plural** (πληθυντικός ευγενείας). Examples from the gov.gr design system (GRNET for the Ministry of Digital Governance): «Ποιος είναι ο ταχυδρομικός σας κώδικας;», «παρακαλούμε να συμπληρώσετε τον ταχυδρομικό σας κώδικα και στη συνέχεια να επιλέξετε τη διεύθυνσή σας», «Δεν γνωρίζετε τον ταχυδρομικό σας κώδικα;» ([govgr]), «Ποια είναι η χώρα της διαμονής σας;» ([govgrQ]).
- The Microsoft *Greek Localization Style Guide* (95-page PDF, modified 04.09.2024) gives the same rule: "Rewrite to use the second person plural (courtesy form)" (§ 3, *Inclusive language*); examples «Θέλετε να συνεχίσετε;», «Δώστε στον υπολογιστή σας ένα όνομα» (§ 2.2.1). Source: https://aka.ms/greek-styleguide (redirects to `download.microsoft.com/…/ell-grc-StyleGuide.pdf`), consulted on 2026-12-14.
- Consequences for the registrar (proposals): imperatives in the plural («Επιλέξτε», «Συμπληρώστε», «Υποβάλετε την αίτηση»); possessive «σας»; buttons «Συνέχεια», «Πίσω», «Αναζήτηση» as on gov.gr; courtesy formulas such as «παρακαλούμε».
- The weak pronoun «σας» takes an accent («σάς») when it could be read as a possessive: «Αυτές οι ρυθμίσεις σάς επιτρέπουν…» (Microsoft guide, § 4.1.15).

### 3.2 Punctuation

- **Question mark**: «;». The character U+037E GREEK QUESTION MARK has the canonical decomposition U+003B (Unicode 18.0.0, `UnicodeData.txt`, https://www.unicode.org/Public/UCD/latest/ucd/UnicodeData.txt, consulted on 2026-12-14): after NFC normalisation, it becomes U+003B. The gov.gr pages use U+003B directly (checked in the source code of the examples). Recommendation: write U+003B in the translation files. The Microsoft guide (§ 4.1.16): "the Latin question mark should be replaced by the Greek question mark".
- **Semicolon**: it does not exist in Greek, since «;» is the question mark. Its equivalent is the **άνω τελεία** «·» (U+0387, canonical decomposition U+00B7): the "semicolon" entry of the Interinstitutional Style Guide is titled «10.1.3. Άνω τελεία» in Greek (https://style-guide.europa.eu/el/content/-/isg/topic?identifier=10.1.3-semicolon). EU texts end the items of a list with «·» (see 848c). An English semicolon must never be copied as is: in Greek, it would read as a question mark; replace it with «·», a comma or a full stop.
- **Quotation marks**: «  » at the first level, “ ” at the second, ‘ ’ at the third (Interinstitutional Style Guide, 10.1.7, https://style-guide.europa.eu/el/content/-/isg/topic?identifier=10.1.7-quotation-marks). Same pair in the CLDR 49 data for `el` (`quotationStart` «, `alternateQuotationStart` “).
- **Capitals**: lower-case initial for common nouns (Interinstitutional Style Guide, 10.3, https://style-guide.europa.eu/el/content/-/isg/topic?identifier=10.3-upper-and-lower-case): «ευρωπαϊκό πορτοφόλι ψηφιακής ταυτότητας», «φορέας καταχώρισης» in running text. Proposal: titles and labels in sentence case (only the first letter in upper case).
- **Unsourced, to be confirmed by the reviewer**: the practice of dropping the tonic accent on words written entirely in capitals (beware of `text-transform: uppercase` in CSS on Greek text).

### 3.3 Dates and times

- Interinstitutional Style Guide, 10.8.2 (https://style-guide.europa.eu/el/content/-/isg/topic?identifier=10.8.2-dates-and-time): in running text, months spelled out in the genitive («στις 10 Ιανουαρίου 1999», «την 1η Οκτωβρίου 2001 στις 14.00»); **24-hour clock** («15.00 και όχι 03.00 μ.μ.»), hours and minutes separated by «.» or «:»; numeric form «17.11.2005» in document references; never a separator in years («2009», not «2.009»).
- CLDR 49 (`cldr-dates-full`, locale `el`): short `d/M/yy`, skeleton `yMd` = `d/M/y`, medium `d MMM y`, long `d MMMM y` (month in the genitive: «Ιανουαρίου», stand-alone form «Ιανουάριος»), skeleton `Hm` = `HH:mm`. Note: the **default** CLDR time format for `el` is 12-hour (`h:mm a`, «π.μ.»/«μ.μ.»), contrary to the guide's preference: force `HH:mm`.
- Proposal for the registrar: tables «14/12/2026», running text «14 Δεκεμβρίου 2026», time «14:30». Mentions such as "Key delivered on DD/MM/YYYY" become «… στις 14/12/2026».

### 3.4 Numbers

- Interinstitutional Style Guide, 10.8.1 (https://style-guide.europa.eu/el/content/-/isg/topic?identifier=10.8.1-numbers): **decimal comma** («5,68 %»); thousands separated by a non-breaking space in the Publications Office's publications, but the full stop is accepted elsewhere "according to the usual practice of our language"; no separator for years, legal act numbers, telephone or bank account numbers. A space before "%" in the OJ, optional elsewhere.
- CLDR 49 (`cldr-numbers-full`, locale `el`): decimal separator «,», thousands separator «.», pattern `#,##0.###`, percentage `#,##0%` (no space), currency `#,##0.00 ¤`.
- Proposal for the registrar: «1.234,5» and «12%» (CLDR format), applied consistently.

### 3.5 Cross-cutting terminology points

- Write **«καταχώριση»** (with ι) and its derivatives «καταχωρίζω», «καταχωρισμένος», never «καταχώρηση» (no occurrence in the texts consulted).
- **«εγκεκριμένος» = "qualified"** throughout the Greek eIDAS. Do not use it for "accepted", "approved" or "validated": write «έγινε δεκτή», «επαληθεύτηκε».
- **«εποπτικός φορέας»** (eIDAS supervisory body, Art. 46a) ≠ **«εποπτική αρχή»** (GDPR supervisory authority, = DPA). The registrar writes "supervisory authority" for the DPA and "supervisory body / supervising authority" for the supervisory body: Greek must use two distinct terms.
- **«ακύρωση»** for the registration of an organisation, **«ανάκληση»** for a certificate. **«αναστολή»** for suspension.
- **Acronyms**: the Greek texts keep PID, EAA, PuB-EAA, RP, WSCD in Latin characters, introduced by «(στο εξής: …)». There is no Greek acronym for WRP, WRPAC, WRPRC or QEAA: in the interface, write the Greek term, possibly followed by the Latin acronym at its first occurrence.
- **Greece = «EL»** in identifiers (848c, Annex I, point 6). Interface language code: `el` (`lang="el"` attribute of the gov.gr pages).
- Entitlement codes (`Service_Provider`, `QEAA_Provider`…) stay in Latin letters: they are machine-readable values. The Greek label displayed is that of Annex I, point 12 of 848.

<!-- Source code links (consulted on 2026-12-14) -->
[eIDAS]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02014R0910-20241018
[848c]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02025R0848-20260811
[1730]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32026R1730
[2977c]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2977-20260811
[2979]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2979
[2979c]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2979-20260811
[2980]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2980
[2982]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32024R2982
[2982c]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:02024R2982-20260811
[RGPD]: https://eur-lex.europa.eu/legal-content/EL/TXT/?uri=CELEX:32016R0679
[govgr]: https://guide.services.gov.gr/docs/html/asking-for-address-pages.html?pattern=true
[govgrQ]: https://guide.services.gov.gr/docs/html/questions-page.html?pattern=true
