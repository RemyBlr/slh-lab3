# Q1: Lesquelles des affirmations suivantes sont vraies ou fausses ? 

## Q1.1: L'*Autorité* peut *accéder* à *toutes les informations* médicales si elle le désire

Faux, l'autorité ne stocke aucune info médicale et n'a pas d'interaction avec le fournisseur (hormis la distribution de la
clef publique (étape 0)).

## Q1.2: L'*Autorité* peut *déterminer* avec *quel médecins* un patient *partage* ses données

Faux, c'est le patient qui peut atténuer et transmettre son biscuit (étape 3). L'autorité n'a pas de visibilité sur ces
2 processus. Elle ne sait pas du tout quelles atténuations ont été faites et à qui ont été transmis les biscuits.

## Q1.3: Un *fournisseur* peut *déterminer* tous les *médecins* avec lesquels un patient *partage ses données*

FAux, le fournisseur ne voit que les demandes d'accès qui lui sont directement addressées (avec un biscuit
valide (étape 4)). Il ne connait que l'activité sur son propre serveur, il ne sait pas par exemple, si un patient
à contacté un autre fournisseur.

## Q1.4: Un *médecin* peut *partager des données* auquelles il a accès *autre médecin*, *sans* le *consentement* du patient.

Vrai, un médecin pourrait transmettre le biscuit directement à un médecin. Le biscuit ne protège que l'accès initial 
aux données, mais pas sa redistribution.

# Q2: *Quelle URL* pouvez-vous utiliser pour enregistrer un médecin ? Sous *quelle CWE* pourrait-t-on classer cette vulnérabilité ?

Adresse : `/register?doctor=true`

CWE-285 : Improper Autorization, dans `directory.rs` (dans le register), il y a un `doctor` qui est optionnel et qui est
accepté dans l'URL sans aucune vérification et validation.

# Q3: *que contient le message* envoyé par le serveur au client, *que contient la réponse* en cas de succès, et *que fait le client* avec la réponse ?

- Avec la requête POST sur `/login`, le client envoie un objet JSON `Login` comme suit `{ "user": "...", "password": "...." }` au serveur.
- En cas de succès, le serveur renvoie un objet JSOn `LoginResponse` comme ceci `{ "uid": "...", "token": "biscuit-encodé-base64" }`
- Le client stock le biscuit dans un fichier local `.karamel-token`.

# Q4: Pour assurer la *confidentialité* des *mots de passe* pendant le processus de login, quelle *fonctionnalité essentielle* devrait absolument être *ajoutée* avant de déployer ce code en *production* ?

Il faut mettre en place le `HTTPS` pour chiffrer les communications. Sinon le mdp circule en clair et n'importe qui
pourrait l'intercepter sur le trafic `HTTP`.

# Q5: Comment la *clé publique* de l'*autorité* est-elle *passée* au processus du serveur de *stockage* ?

C'est l'autorité qui écrit (export) la clef public dans un fichier `.pubkey.bin` (dans la méthode `server()` dans `directory.rs`).
Et lors du démarrage, c'est le fournisseur qui lit (import) la clef via `server()` dans `store.rs`.

# Q6: `read_report` dans `bin/store.rs` renvoie une erreur 404 si l'ID du rapport demandé n'existe pas, *avant* de procéder à la décision d'autorisation. *Est-ce un problème ?* *Justifier*.

Oui, je pense que c'est un problème, car on donne trop d'informations. On pourrait essayer plusieurs ID de rapport et
suivant la réponse on sait si un rapport existe ou pas. Si on essaie un ID et qu'on reçoit une erreur 403, ça voudrait dire
que le rapport existe mais qu'on a pas accès. Retourner dans tous les cas une 403 serait peut-être une bonne chose à faire.

# Q7: Le serveur d'autorité implémente un mécanisme de *défense* contre un *canal auxiliaire* pour empêcher l'énumération des utilisateurs. *Est-ce pertinent ?* *Justifier*.

Oui c'est pertinent. Le `verify()` dans `password.rs` utilise un hash vide dans le cas ou un utilisateur n'existe pas, 
ce qui rend le temps de réponse constant. De cette manière, il est impossible de savoir si un utilisateur existe ou pas.

# Q8: *Listez* les noms des *faits datalog* disponibles pour effectuer l'autorisation, en *indiquant* ceux provenant du *biscuit* et ceux provenant du *contexte* de la requête

Biscuit (dans `directory.rs`):
- user(user_id)
- is_doctor(user_id, bool)

Contexte (dans `authorization.rs`):
- `add_report_facts()` :
  - id(report_id)
  - author(author_report_id)
  - patient(patient_id)
  - report_time(report_creation_date)
  - keyword(set)
- `add_patient_facts()` :
  - patient(patient_id)
  - blood_type(string)
  - gender(string)

# Q9: Par rapport à un système d'*ABAC*, y a-t-il des *limitations* sur la manière dont les *règles* d'accès peuvent dépendre du *contenu* d'un rapport ?

Oui, il y a des limiatations, il n'y a pas d'accès au contenu textuel du report. Il est possible d'accéder aux métadonnées du rapport
(p.ex l'auteur, le patient, etc.), mais le contenu en lui même n'est jamais injecté (comme vu à la question précédente).
En pratique, avec ces limitations, il n'est pas possible de filtrer le texte et d'analyser son contenu.
(Pas certain d'avoir bien compris la question, donc pas certain de ma réponse)

# Q11: Dans le système tel qu'il est implémenté, *que se passe-t-il* si un utilisateur *perd* ses *droits* de *médecin* ? Que proposez-vous pour *limiter le problème*, *sans modifier* la structure des *communications* entre les différentes parties ?

Si un médecin perd ses droits alors qu'il est authentifié, le biscuit reste valide et le médecin peut encore accéder
aux données.
Il serait possible d'ajouter une date d'expiration sur les biscuits, lors du login par exemple. Ainsi un biscuit serait
révoqué après, disons 24h, et il faudrait repasser par la vérification pour avoir accès aux données.

# Q12: *Proposez* une *commande* pour créer un token attenué permettant l'accès à *chacun de ces cas*:


# Q12.1: *un seul rapport* en particulier

Il est possible d'obtenir la liste des rapport avec `cargo run -- list`, ensuite utiliser l'ID souhaité dans la commande suivante.

`cargo run -- lock 'check if id($id), $id == <ID_RAPPORT>'`

# Q12.2:  *tous les rapports* concernant les problèmes de coeur (*keyword* "heart"), et *postérieurs* au *1er janvier 2010*

`cargo run -- lock 'check if keyword($k), $k.contains("heart"), report_time($time), $time > 2010-01-01T00:00:00Z'`

Il faut ajouter l'heure à la date, en faisant `cargo run -- list` la date est bizarre en ne mettant pas l'heure.

# Q12.3: *tous les rapports* par un *médecin* particulier

`cargo run -- lock 'check if author($a), $a == <ID_MEDECIN>'`

On pourrait aussi spécifier une opération pour le médecin, comme ceci (avec "read-report" comme opération) :

`cargo run -- lock 'check if author($a), $a == <ID_MEDECIN>, operation($o), $o == "<NOM_OPERATION>"'`
