// Avant d'entrer : connexion, et assistant de première installation.

import { api, bouton, champ, formulaire, h, icone, nox, remplir } from './outils.js';

const decor = (titre, texte, taille = 300) =>
  h('div', { class: 'entree-decor' }, h('img', { src: '/images/logo-clair.svg', alt: 'Nexlog', width: 170, height: 48, class: 'entree-logo' }), h('div', { class: 'entree-slogan' }, h('p', { class: 'geant' }, titre), h('p', null, texte)), nox('veille', taille));

export function afficherConnexion(app, accueil, suite) {
  const code = h('div', { hidden: true }, champ('code', 'Code à six chiffres de votre téléphone', { clavier: 'numeric', auto: 'one-time-code', max: 6 }));
  const f = formulaire([
    champ('identifiant', 'Identifiant', { requis: true, auto: 'username', premier: true }),
    champ('mot_de_passe', 'Mot de passe', { requis: true, type: 'password', auto: 'current-password' }),
    code,
  ], 'Se connecter', async (v) => {
    const r = await api('POST', '/api/connexion', v);
    if (r.code_requis) {
      code.hidden = false;
      code.querySelector('input').focus();
      return;
    }
    await suite();
  }, { classe: 'entree-form' });
  remplir(app, h('main', { class: 'entree' },
    decor('Tous vos logs, une alerte claire.', 'La sécurité lisible, même sans expert.'),
    h('section', { class: 'entree-zone' },
      h('div', { class: 'entree-boite' },
        h('h1', null, 'Bonjour'),
        h('span', { class: 'trait' }),
        h('p', { class: 'chapeau' }, accueil.entreprise ? `Connectez-vous pour voir la sécurité de ${accueil.entreprise}.` : 'Connectez-vous pour voir la sécurité de votre entreprise.'),
        f,
        h('details', { class: 'discret' }, h('summary', null, 'Mot de passe oublié ?'),
          h('p', null, 'Votre administrateur Nexlog peut le remplacer dans Réglages, rubrique Utilisateurs.'),
          h('p', null, 'Si vous êtes l\'administrateur, lancez sur le serveur : ', h('code', { brut: true }, 'sudo nexlog-serveur mot-de-passe IDENTIFIANT')))))));
  f.querySelector('input').focus();
}

const JOURS = ['Lun', 'Mar', 'Mer', 'Jeu', 'Ven', 'Sam', 'Dim'];

/** Horaires de travail : ce qui se passe la nuit pèse plus lourd. */
export function champHoraires(v) {
  const x = v || { debut: '08:00', fin: '19:00', jours: [0, 1, 2, 3, 4] };
  return h('fieldset', { class: 'horaires' }, h('legend', null, 'Quand travaille-t-on dans l\'entreprise ?'),
    h('div', { class: 'jours' }, JOURS.map((j, i) => {
      const c = h('input', { type: 'checkbox', name: `jour${i}`, id: `j${i}` });
      c.checked = x.jours.includes(i);
      return [c, h('label', { for: `j${i}` }, j)];
    })),
    h('div', { class: 'duo' }, champ('debut', 'De', { type: 'time', valeur: x.debut, requis: true }), champ('fin', 'À', { type: 'time', valeur: x.fin, requis: true })),
    h('p', { class: 'aide' }, 'Une connexion à 3 heures du matin n\'a pas le même sens qu\'à 10 heures.'));
}
export const lireHoraires = (v) => ({ debut: v.debut, fin: v.fin, jours: [0, 1, 2, 3, 4, 5, 6].filter((i) => v[`jour${i}`]) });

export function afficherAssistant(app, suite) {
  const reponses = {};
  let etape = 0;
  const zone = h('div', { class: 'entree-boite' });
  const retour = () => bouton('Retour', 'clair', () => { etape--; dessiner(); });
  const ETAPES = [
    ['Votre entreprise', 'Trois écrans, deux minutes, et Nexlog veille.', () => [
      champ('code', 'Code d\'installation', { requis: true, valeur: reponses.code, exemple: 'XXXXXX-XXXXXX', premier: true, aide: 'Il s\'affiche à la fin de l\'installation du serveur. Vous pouvez le revoir avec la commande « sudo nexlog-serveur code ».' }),
      champ('entreprise', 'Nom de l\'entreprise', { requis: true, valeur: reponses.entreprise, auto: 'organization', max: 100 }),
      champHoraires(reponses.horaires),
    ], (v) => {
      if (![0, 1, 2, 3, 4, 5, 6].some((i) => v[`jour${i}`])) throw new Error('Cochez au moins un jour de travail.');
      Object.assign(reponses, { code: v.code, entreprise: v.entreprise, horaires: lireHoraires(v) });
    }],
    ['Qui prévenir ?', 'Nexlog pose une question simple à l\'entreprise, et envoie le dossier technique à votre prestataire.', () => [
      champ('courriel_entreprise', 'E-mail de la personne à prévenir dans l\'entreprise', { type: 'email', valeur: reponses.courriel_entreprise, auto: 'email', facultatif: true, aide: 'Souvent le gérant. Il recevra des questions en français, sans jargon.' }),
      champ('prestataire_nom', 'Nom du prestataire informatique', { valeur: reponses.prestataire_nom, facultatif: true, max: 100 }),
      h('div', { class: 'duo' },
        champ('courriel_prestataire', 'Son e-mail', { type: 'email', valeur: reponses.courriel_prestataire, facultatif: true }),
        champ('prestataire_telephone', 'Son téléphone', { type: 'tel', valeur: reponses.prestataire_telephone, facultatif: true, max: 30 })),
    ], (v) => Object.assign(reponses, v)],
    ['Votre compte', 'C\'est avec lui que vous ouvrirez Nexlog.', () => [
      h('div', { class: 'duo' },
        champ('nom', 'Votre nom', { requis: true, valeur: reponses.nom, auto: 'name', max: 80, premier: true }),
        champ('identifiant', 'Identifiant', { requis: true, valeur: reponses.identifiant, auto: 'username', max: 60, aide: 'Sans espace.' })),
      champ('mot_de_passe', 'Mot de passe', { requis: true, type: 'password', auto: 'new-password', minimum: 12, aide: 'Au moins 12 caractères. Une phrase courte est plus facile à retenir et plus sûre.' }),
      champ('confirmation', 'Encore une fois', { requis: true, type: 'password', auto: 'new-password' }),
    ], async (v) => {
      if (v.mot_de_passe !== v.confirmation) throw new Error('Les deux mots de passe sont différents.');
      Object.assign(reponses, { nom: v.nom, identifiant: v.identifiant });
      try {
        await api('POST', '/api/initialiser', { ...reponses, mot_de_passe: v.mot_de_passe });
      } catch (e) {
        // Le code est demandé au premier écran : y revenir pour le corriger.
        if (/code/.test(e.message)) { etape = 0; dessiner(e.message); return; }
        throw e;
      }
      await suite();
    }],
  ];
  function dessiner(erreur) {
    const [titre, texte, champs, valider] = ETAPES[etape];
    const derniere = etape === ETAPES.length - 1;
    const f = formulaire(champs(), derniere ? 'Terminer l\'installation' : 'Continuer', async (v) => {
      const ici = etape;
      await valider(v);
      if (!derniere && etape === ici) { etape++; dessiner(); }
    }, { avant: etape > 0 && retour(), classe: 'entree-form' });
    remplir(zone,
      h('ol', { class: 'etapes', 'aria-label': 'Avancement' }, ETAPES.map(([t], i) => h('li', { class: i < etape ? 'faite' : i === etape ? 'encours' : '', 'aria-current': i === etape ? 'step' : null }, h('span', null, i < etape ? icone('coche', 14) : i + 1), t))),
      h('h1', { tabindex: -1 }, titre), h('span', { class: 'trait' }), h('p', { class: 'chapeau' }, texte),
      erreur && h('p', { class: 'erreur-form', role: 'alert' }, icone('alerte', 18), erreur), f);
    (f.querySelector('input') || f).focus();
  }
  remplir(app, h('main', { class: 'entree' }, decor('Bienvenue.', 'Nox garde un œil sur vos ordinateurs, jour et nuit. Il vous écrit seulement quand cela en vaut la peine.', 300), h('section', { class: 'entree-zone' }, zone)));
  dessiner();
}
