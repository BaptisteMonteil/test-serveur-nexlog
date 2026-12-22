// Réglages, regroupés par question plutôt que par composant technique.

import { champHoraires, lireHoraires } from './entree.js';
import { aCopier, agir, annoncer, api, bouton, champ, confirmer, dialogue, formulaire, h, icone, ilya, interrupteur, lire, mot, nombre, octets, onglets, pluriel, quand, remplir, svg, titrePage } from './outils.js';

const ROLES = [['lecteur', 'Lecture seule'], ['prestataire', 'Prestataire'], ['admin', 'Administrateur']];
const EXPLICATIONS = { lecteur: 'Voit les alertes et répond aux questions. Idéal pour le gérant.', prestataire: 'Traite les alertes, ajoute des machines, règle la détection.', admin: 'Peut tout faire, y compris gérer les utilisateurs et les réglages.' };

const enregistrer = async (v) => { await api('PUT', '/api/reglages', v); annoncer('Enregistré'); };
const carte = (titre, texte, ...x) => h('section', { class: 'carte' }, h('h2', null, titre), texte && h('p', { class: 'chapeau' }, texte), ...x);
const lectureSeule = (ctx) => !ctx.admin && h('p', { class: 'bande douce' }, icone('info', 20), 'Seul un administrateur peut modifier ces réglages.');

// ───────────── Entreprise ─────────────

async function entreprise(zone, ctx) {
  const r = await lire('/api/reglages');
  const horaires = champHoraires(r.horaires);
  remplir(zone, lectureSeule(ctx),
    carte('L\'entreprise', null, formulaire([
      champ('entreprise', 'Nom', { valeur: r.entreprise, max: 100 }),
      horaires,
      h('h3', null, 'Qui prévenir ?'),
      champ('courriel_entreprise', 'E-mail dans l\'entreprise', { type: 'email', valeur: r.courriel_entreprise, aide: 'Reçoit les questions simples et les alertes urgentes.' }),
      champ('prestataire_nom', 'Prestataire informatique', { valeur: r.prestataire_nom, max: 100 }),
      h('div', { class: 'duo' }, champ('courriel_prestataire', 'Son e-mail', { type: 'email', valeur: r.courriel_prestataire, aide: 'Reçoit les dossiers techniques.' }), champ('prestataire_telephone', 'Son téléphone', { type: 'tel', valeur: r.prestataire_telephone, max: 30 })),
      champ('escalade_heures', 'Sans réponse à une question, prévenir le prestataire au bout de', { type: 'number', min: 1, max: 72, valeur: r.escalade_heures, unite: 'heures' }),
      interrupteur('resume_hebdo', 'Envoyer un résumé chaque lundi matin', r.resume_hebdo, { aide: 'Une phrase si tout va bien.' }),
    ], 'Enregistrer', async (v) => {
      const { entreprise: nom, courriel_entreprise, prestataire_nom, courriel_prestataire, prestataire_telephone, escalade_heures } = v;
      await enregistrer({ entreprise: nom, courriel_entreprise, prestataire_nom, courriel_prestataire, prestataire_telephone, escalade_heures: Number(escalade_heures), resume_hebdo: !!v.resume_hebdo, horaires: lireHoraires(v) });
    })));
}

// ───────────── E-mails ─────────────

const FOURNISSEURS = {
  '': ['Choisir votre messagerie…'], ovh: ['OVH', 'ssl0.ovh.net', 465, 'tls'], google: ['Gmail ou Google Workspace', 'smtp.gmail.com', 465, 'tls'], microsoft: ['Microsoft 365', 'smtp.office365.com', 587, 'starttls'],
  orange: ['Orange', 'smtp.orange.fr', 465, 'tls'], free: ['Free', 'smtp.free.fr', 465, 'tls'], ionos: ['IONOS', 'smtp.ionos.fr', 465, 'tls'], gandi: ['Gandi', 'mail.gandi.net', 465, 'tls'], infomaniak: ['Infomaniak', 'mail.infomaniak.com', 465, 'tls'],
};

async function courriels(zone, ctx) {
  const r = await lire('/api/reglages');
  const f = formulaire([
    champ('fournisseur', 'Votre messagerie', { choix: Object.entries(FOURNISSEURS).map(([k, v]) => [k, v[0]]), aide: 'Remplit les trois champs suivants. Avec Gmail ou Microsoft, il faut souvent créer un « mot de passe d\'application ».' }),
    h('div', { class: 'trio' }, champ('smtp_serveur', 'Serveur d\'envoi (SMTP)', { valeur: r.smtp_serveur, exemple: 'smtp.exemple.fr' }), champ('smtp_port', 'Port', { type: 'number', min: 1, max: 65535, valeur: r.smtp_port }),
      champ('smtp_securite', 'Chiffrement', { choix: [['tls', 'TLS'], ['starttls', 'STARTTLS'], ['aucune', 'Aucun (réseau local)']], valeur: r.smtp_securite })),
    h('div', { class: 'duo' }, champ('smtp_identifiant', 'Identifiant', { valeur: r.smtp_identifiant }), champ('smtp_mdp', 'Mot de passe', { type: 'password', auto: 'new-password', exemple: r.smtp_mdp_present ? 'Déjà enregistré' : '', aide: r.smtp_mdp_present ? 'Laissez vide pour garder l\'actuel.' : null })),
    champ('smtp_expediteur', 'Adresse d\'expédition', { type: 'email', valeur: r.smtp_expediteur, exemple: 'nexlog@votre-entreprise.fr' }),
    champ('adresse_publique', 'Adresse de cette console dans les e-mails', { valeur: r.adresse_publique, exemple: `https://${r.adresses[0] || 'nexlog.local'}`, aide: 'Les boutons des e-mails ouvrent cette adresse. Elle doit être joignable par la personne qui reçoit l\'e-mail.' }),
  ], 'Enregistrer', async (v) => {
    const { fournisseur, smtp_mdp, ...x } = v;
    await enregistrer({ ...x, smtp_port: Number(x.smtp_port), ...(smtp_mdp ? { smtp_mdp } : {}) });
  });
  f.elements.fournisseur.addEventListener('change', (e) => {
    const [, serveur, port, securite] = FOURNISSEURS[e.target.value];
    if (serveur) { f.elements.smtp_serveur.value = serveur; f.elements.smtp_port.value = port; f.elements.smtp_securite.value = securite; }
  });
  remplir(zone, lectureSeule(ctx), carte('L\'envoi des e-mails', 'Nexlog envoie ses messages avec la messagerie de votre choix, directement depuis ce serveur.', f),
    carte('Vérifier', 'Enregistrez d\'abord, puis envoyez-vous un message.', formulaire(champ('destinataire', 'Envoyer un e-mail d\'essai à', { type: 'email', requis: true, valeur: r.courriel_entreprise || r.courriel_prestataire }), 'Envoyer', async (v) => { await api('POST', '/api/reglages/courriel-test', v); annoncer('E-mail envoyé. Regardez aussi dans les indésirables.'); }, { genre: 'clair' })),
    ctx.technicien && carte('Tester toute la chaîne', 'Nexlog crée une fausse question et vous l\'envoie, comme une vraie. Répondez\u2011y : vous aurez vu tout le trajet, de la détection à la réponse.',
      bouton('Tester mon installation', 'clair', (e) => agir(e, () => api('POST', '/api/test-installation', {}), 'Question créée. L\'e-mail part dans une minute.'))));
}

// ───────────── Sensibilité ─────────────

async function sensibilite(zone, ctx) {
  const r = await lire('/api/reglages');
  const dire = (n) => (n <= -6 ? 'Très discret : seulement ce qui est très suspect.' : n < 0 ? 'Discret : un peu moins de questions.' : n === 0 ? 'Équilibré : le réglage conseillé.' : n < 6 ? 'Attentif : un peu plus de questions.' : 'Très attentif : tout ce qui sort de l\'ordinaire.');
  const texte = h('p', { class: 'aide', 'aria-live': 'polite' }, dire(r.sensibilite));
  const curseur = champ('sensibilite', 'À quel point Nexlog doit-il être prudent ?', { type: 'range', min: -10, max: 10, pas: 1, valeur: r.sensibilite, classe: 'curseur' });
  curseur.querySelector('input').addEventListener('input', (e) => remplir(texte, dire(Number(e.target.value))));
  remplir(zone, lectureSeule(ctx),
    carte('Sensibilité', null, formulaire([
      curseur, h('div', { class: 'curseur-bornes', 'aria-hidden': 'true' }, h('span', null, 'Discret'), h('span', null, 'Équilibré'), h('span', null, 'Attentif')), texte,
      champ('apprentissage_jours', 'Apprendre les habitudes d\'une nouvelle machine pendant', { type: 'number', min: 0, max: 60, valeur: r.apprentissage_jours, unite: 'jours' }),
      champ('silence_minutes', 'S\'inquiéter du silence d\'un serveur après', { type: 'number', min: 3, max: 1440, valeur: r.silence_minutes, unite: 'minutes' }),
    ], 'Enregistrer', (v) => enregistrer({ sensibilite: Number(v.sensibilite), apprentissage_jours: Number(v.apprentissage_jours), silence_minutes: Number(v.silence_minutes) }))));
}

// ───────────── Conservation ─────────────

async function conservation(zone, ctx) {
  const [r, a] = await Promise.all([lire('/api/reglages'), lire('/api/archives')]);
  const resultat = h('div', { role: 'status' });
  const presentes = a.archives.filter((x) => !x.supprimee);
  remplir(zone, lectureSeule(ctx),
    carte('Combien de temps garder les journaux ?', 'Les journaux récents se consultent dans la page Journaux. Les plus anciens sont rangés dans des archives compressées, une par jour.', formulaire([
      h('div', { class: 'duo' }, champ('retention_jours', 'Consultables pendant', { type: 'number', min: 3, max: 400, valeur: r.retention_jours, unite: 'jours' }), champ('archives_jours', 'Archivés pendant', { type: 'number', min: 7, max: 3650, valeur: r.archives_jours, unite: 'jours', aide: 'La CNIL recommande de 6 mois à 1 an pour des journaux de sécurité.' })),
    ], 'Enregistrer', (v) => enregistrer({ retention_jours: Number(v.retention_jours), archives_jours: Number(v.archives_jours) }))),
    carte('Archives', ['Chaque archive porte l\'', mot('empreinte', 'empreinte'), ' de la précédente : modifier ou retirer une journée se voit.'],
      presentes.length === 0 ? h('p', { class: 'rien' }, 'La première archive sera créée la nuit prochaine.') : [
        h('p', null, `${pluriel(presentes.length, 'archive', 'archives')}, ${octets(presentes.reduce((s, x) => s + x.octets, 0))}. La plus ancienne date du ${quand(new Date(`${presentes[presentes.length - 1].jour}T12:00`).getTime(), false)}.`),
        h('div', { class: 'actions gauche' }, bouton('Vérifier les archives', 'nuit', (e) => agir(e, async () => {
          const v = await api('POST', '/api/archives/verification');
          remplir(resultat, v.problemes.length === 0 ? h('p', { class: 'bon' }, icone('coche', 20), `${pluriel(v.verifiees, 'archive vérifiée', 'archives vérifiées')}. Aucune n'a été modifiée.`) : h('div', { class: 'erreur-form' }, icone('alerte', 20), h('ul', null, v.problemes.map((p) => h('li', null, p)))));
        }))), resultat,
        h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Jour', 'Événements', 'Taille', 'Empreinte'].map((t) => h('th', { scope: 'col' }, t)))),
          h('tbody', null, a.archives.slice(0, 60).map((x) => h('tr', { class: x.supprimee ? 'passee' : null }, h('td', { 'data-titre': 'Jour' }, x.jour.split('-').reverse().join('/')), h('td', { 'data-titre': 'Événements' }, nombre(x.evenements)), h('td', { 'data-titre': 'Taille' }, x.supprimee ? 'durée dépassée' : octets(x.octets)), h('td', { 'data-titre': 'Empreinte' }, h('code', { brut: true }, `${x.chaine.slice(0, 16)}…`))))))]),
    carte('Certificat', 'Pour supprimer l\'avertissement du navigateur, installez l\'autorité de votre serveur sur vos ordinateurs, dans « Autorités de certification racines de confiance ».',
      h('div', { class: 'actions gauche' }, h('a', { class: 'bouton clair', href: '/autorite.pem', download: 'nexlog-autorite.crt' }, icone('cle', 18), 'Télécharger l\'autorité')), h('p', { class: 'discret' }, 'Empreinte de votre serveur Nexlog :'), aCopier(r.empreinte)));
}

// ───────────── Utilisateurs ─────────────

function ajouterUtilisateur(ctx) {
  const aide = h('p', { class: 'aide' }, EXPLICATIONS.lecteur);
  dialogue('Nouvel utilisateur', (fermer) => {
    const f = formulaire([
      h('div', { class: 'duo' }, champ('nom', 'Nom', { requis: true, max: 80, premier: true }), champ('identifiant', 'Identifiant', { requis: true, max: 60 })),
      champ('role', 'Il pourra…', { choix: ROLES }), aide,
      champ('mot_de_passe', 'Mot de passe provisoire', { requis: true, minimum: 12, aide: 'Au moins 12 caractères. Demandez-lui de le changer dans « Mon compte ».' }),
    ], 'Ajouter', async (v) => { await api('POST', '/api/utilisateurs', v); fermer(); await ctx.recharger(); }, { avant: bouton('Annuler', 'clair', fermer) });
    f.elements.role.addEventListener('change', (e) => remplir(aide, EXPLICATIONS[e.target.value]));
    return f;
  });
}

function modifierUtilisateur(u, ctx) {
  dialogue(u.nom, (fermer) => {
    const faire = (corps, texte) => async () => { await api('PATCH', `/api/utilisateurs/${u.id}`, corps); annoncer(texte); fermer(); await ctx.recharger(); };
    return [
      formulaire(champ('role', 'Rôle', { choix: ROLES, valeur: u.role }), 'Changer le rôle', (v) => faire({ role: v.role }, 'Rôle modifié')(), { genre: 'clair' }),
      formulaire(champ('mot_de_passe', 'Nouveau mot de passe', { requis: true, minimum: 12, aide: 'Ses sessions ouvertes seront fermées.' }), 'Remplacer le mot de passe', (v) => faire(v, 'Mot de passe remplacé')(), { genre: 'clair' }),
      h('div', { class: 'actions gauche' },
        u.double_authentification && bouton('Retirer la double authentification', 'lien', (e) => agir(e, faire({ retirer_double_authentification: true }, 'Double authentification retirée'))),
        u.id !== ctx.moi.id && bouton('Supprimer cet utilisateur', 'lien danger', () => confirmer(`Supprimer ${u.nom} ?`, 'Ses sessions seront fermées. Ce qu\'il a fait reste dans l\'historique.', 'Supprimer', async () => { await api('DELETE', `/api/utilisateurs/${u.id}`); fermer(); await ctx.recharger(); }))),
    ];
  });
}

async function utilisateurs(zone, ctx) {
  const d = await lire('/api/utilisateurs');
  remplir(zone, h('div', { class: 'barre' }, h('p', { class: 'chapeau' }, 'Donnez à chacun son propre accès : l\'historique dira qui a fait quoi.'), bouton('Ajouter un utilisateur', 'nuit', () => ajouterUtilisateur(ctx), { icone: 'plus' })),
    h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Nom', 'Rôle', 'Double authentification', 'Dernière visite', ''].map((t) => h('th', { scope: 'col' }, t)))),
      h('tbody', null, d.utilisateurs.map((u) => h('tr', null,
        h('td', { 'data-titre': 'Nom' }, h('strong', null, u.nom), h('br'), h('span', { class: 'discret' }, u.identifiant)), h('td', { 'data-titre': 'Rôle' }, ROLES.find(([r]) => r === u.role)?.[1]),
        h('td', { 'data-titre': 'Double authentification' }, u.double_authentification ? h('span', { class: 'bon' }, icone('coche', 16), 'Activée') : 'Non'), h('td', { 'data-titre': 'Dernière visite' }, u.vu ? ilya(u.vu) : 'jamais'),
        h('td', null, h('button', { type: 'button', class: 'rond', 'aria-label': `Modifier ${u.nom}`, title: 'Modifier', onclick: () => modifierUtilisateur(u, ctx) }, icone('crayon', 18))))))));
}

// ───────────── Historique ─────────────

async function historique(zone) {
  const d = await lire('/api/activite');
  remplir(zone, h('p', { class: 'chapeau' }, 'Ce que les utilisateurs ont fait dans Nexlog. Cet historique ne peut pas être modifié depuis l\'interface.'),
    h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Quand', 'Qui', 'Quoi', 'Depuis'].map((t) => h('th', { scope: 'col' }, t)))),
      h('tbody', null, d.activite.map((x) => h('tr', null, h('td', { 'data-titre': 'Quand' }, quand(x.ts)), h('td', { 'data-titre': 'Qui' }, x.auteur), h('td', { 'data-titre': 'Quoi' }, h('strong', null, x.action), x.detail && [h('br'), h('span', { class: 'discret' }, x.detail)]), h('td', { 'data-titre': 'Depuis' }, x.ip))))));
}

// ───────────── Mon compte ─────────────

function activerDouble(ctx) {
  dialogue('Double authentification', (fermer) => {
    const zone = h('div', null, h('div', { class: 'chargement' }));
    api('POST', '/api/moi/double-authentification').then((d) => remplir(zone,
      h('ol', { class: 'gestes' },
        h('li', null, 'Ouvrez une application de codes sur votre téléphone (Google Authenticator, Microsoft Authenticator, FreeOTP…).'),
        h('li', null, 'Scannez ce dessin.', svg('svg', { viewBox: `-2 -2 ${d.taille + 4} ${d.taille + 4}`, class: 'qr', role: 'img', 'aria-label': 'QR code' }, svg('path', { d: d.dessin })),
          h('details', { class: 'discret' }, h('summary', null, 'Impossible de scanner ?'), h('p', null, 'Saisissez cette clé dans l\'application :'), aCopier(d.secret))),
        h('li', null, 'Entrez le code à six chiffres affiché par l\'application.')),
      formulaire(champ('code', 'Code', { requis: true, clavier: 'numeric', auto: 'one-time-code', max: 6 }), 'Activer', async (v) => { await api('PUT', '/api/moi/double-authentification', { secret: d.secret, code: v.code }); annoncer('Double authentification activée'); fermer(); await ctx.recharger(); }))).catch((e) => remplir(zone, h('p', { class: 'erreur-form' }, e.message)));
    return zone;
  });
}

async function compte(zone, ctx) {
  const m = await lire('/api/moi');
  remplir(zone,
    carte('Mot de passe', null, formulaire([
      champ('actuel', 'Mot de passe actuel', { type: 'password', requis: true, auto: 'current-password' }), champ('nouveau', 'Nouveau mot de passe', { type: 'password', requis: true, minimum: 12, auto: 'new-password', aide: 'Au moins 12 caractères. Une phrase courte convient très bien.' }), champ('confirmation', 'Encore une fois', { type: 'password', requis: true, auto: 'new-password' }),
    ], 'Changer', async (v, f) => {
      if (v.nouveau !== v.confirmation) throw new Error('Les deux mots de passe sont différents.');
      await api('POST', '/api/moi/mot-de-passe', { actuel: v.actuel, nouveau: v.nouveau });
      f.reset();
      annoncer('Mot de passe changé');
    })),
    carte('Double authentification', 'Un code de votre téléphone s\'ajoute au mot de passe. C\'est la protection la plus efficace contre un mot de passe volé.',
      m.double_authentification
        ? [h('p', { class: 'bon' }, icone('coche', 20), 'Activée'), bouton('Désactiver', 'lien danger', () => dialogue('Désactiver la double authentification', (fermer) => formulaire(champ('mot_de_passe', 'Confirmez avec votre mot de passe', { type: 'password', requis: true, auto: 'current-password' }), 'Désactiver', async (v) => { await api('DELETE', '/api/moi/double-authentification', v); fermer(); await ctx.recharger(); }, { genre: 'danger', avant: bouton('Annuler', 'clair', fermer) })))]
        : bouton('Activer', 'nuit', () => activerDouble(ctx))),
    h('p', { class: 'discret' }, `Nexlog ${m.version}`));
}

// ───────────── Page ─────────────

const RUBRIQUES = [['entreprise', 'Entreprise', entreprise, 'technicien'], ['courriels', 'E-mails', courriels, 'technicien'], ['sensibilite', 'Sensibilité', sensibilite, 'technicien'], ['conservation', 'Conservation', conservation, 'technicien'], ['utilisateurs', 'Utilisateurs', utilisateurs, 'admin'], ['historique', 'Historique', historique, 'technicien'], ['compte', 'Mon compte', compte, 'tous']];

export async function afficher(zone, [onglet], ctx) {
  const l = RUBRIQUES.filter(([, , , a]) => a === 'tous' || ctx[a]);
  const [cle, titre, f] = l.find(([c]) => c === onglet) || l[0];
  const corps = h('div', { class: 'reglages' });
  await f(corps, ctx);
  remplir(zone, titrePage('Réglages'), onglets('Rubriques', l.map(([c, t]) => [`/reglages/${c}`, t]), `/reglages/${cle}`), corps);
  if (!ctx.admin && cle !== 'compte') corps.querySelectorAll('.carte form input, .carte form select, .carte form textarea, .carte form button[type=submit]').forEach((e) => { e.disabled = true; });
  return { titre };
}
