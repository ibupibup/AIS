BEGIN;
SET LOCAL TIME ZONE 'UTC';
INSERT INTO owners(name) VALUES ('Алиса Северова'),('Борис Луговой'),('Сервис отчётности');
INSERT INTO users(login,password_hash,role,owner_id) VALUES
('alice','fd80f051336d3f23ca2eee85695d0c4f:fb8298d0b6f1529ee21bc3aab3bcbcb8a5eadd0460e41a778f3b3ec90989234b9243233efe65f3a8b2eefaf629d6f9cd15f99fd564bd2f1efdc8095ff8a362e4','user',1),
('boris','438bd5da291aaa710eedb4d876e040b9:56738bfdd9b14abd167c9039b23fcd40327c0c90c4d37d1be6d005e0e93190f7266ed6823c2dc87a67c2b523a19a6ab10ce6ea9e0245c6300269d68578a7e0c5','user',2),
('security','28be3feffd40b3ac1492b40faeb9595c:7ea1dc56615e907a57856299a9848cfe18213ce056d3aa217fa7bfb5424042f5fedf2cf7e8a4cceb8c7810dc360fa1a30fc65c7a32432b3b2a35af5984fde08c','security',NULL),
('sysadmin','b2947a9b6b4a0ceebeee97374488e1d6:2b8956e9ca1efc513eec93d224ab3f8b868fef09753849aa45f62c3b63f2df6b3f88e61f8b9ef1121facdc484533e08a81f89b2489aa4b59a275a6e599412763','system',NULL);
INSERT INTO users(login,password_hash,role) VALUES
('ra1', '5ecb91015a3105ec0417c3f05c77e82d:ed6477b5842b5f53ef7155fdf2875695b6f07fe67d984b098ebc1fd6ebbc20a4dee45647e4fe8c34ef311a4bcfb1e8aee5d3405fc351fa45b7549553e4685242', 'ra_officer'),
('ra2', 'fd6a271c99f159d7f7606117e5a7f631:b20630456218cbad0bcd3b4a80fcc93ff0b08a1839b4b46f35cea412360d31fd29ab53c59ab435c876fce8e0ea3fb5d6ff1ddb9cd133aa6fb39011cf6c2bce49', 'ra_officer'),
('auditor', '3c7c76c36a551b0429c1c935312e07f2:e826e4d95cf4d6f182bcb371514c8bd0f0d3529b6f7e2980d376808ce2e05f526d5231db986cf87b00db6d80a2d908b48d40f31aa2f43a7ecc06f7e4b22756cc', 'auditor');
INSERT INTO users(login,password_hash,role,owner_id) VALUES ('report-owner','1e3abf3dcf8f2e02f2bb81f366d1a32b:fffca229d61dd1a70370a7952652ee49284dd317e70d6ff77d8cb88916913abe4c1aa81bf958b0bdeb1efa8e7b1699facbe6eeae8711098f85b96d92a8a2570c','user',3);
INSERT INTO keys(owner_id,label,algorithm,fingerprint,expires_on) VALUES
 (1,'Рабочая станция А-01','RSA 3072','06b4f4a24c77228e05adabd878b71bf28f817e4952a3ac8fb85c37dc0b11d0a8',current_date+12),
 (2,'Сервис документооборота','ГОСТ Р 34.10-2012',repeat('b2',32),NULL),
 (3,'Шлюз отчётности','ECDSA P-256','466bbfd080fea9643fc3965d2f5e30e68e02eb9b15849ff5aaac012b2b865f1a',current_date+90);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('issue',1,1,1,NULL,'',('2024-12-29 09:00Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=1;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=1;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (1,'approved',5,(('2024-12-29 09:00Z')::timestamptz)-interval '1 hour'), (1,'done',6,('2024-12-29 09:00Z')::timestamptz);
INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until) SELECT 'CD-0000000001',ca_id,key_id,id,(('2024-12-29 09:00Z')::timestamptz)::date,(('2024-12-29 09:00Z')::timestamptz)::date+365 FROM requests WHERE id=1;
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(1,'issue',1,('2024-12-29 09:00Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('issue',2,1,2,NULL,'',('2025-01-04 09:00Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=2;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=2;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (2,'approved',5,(('2025-01-04 09:00Z')::timestamptz)-interval '1 hour'), (2,'done',6,('2025-01-04 09:00Z')::timestamptz);
INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until) SELECT 'CD-0000000002',ca_id,key_id,id,(('2025-01-04 09:00Z')::timestamptz)::date,(('2025-01-04 09:00Z')::timestamptz)::date+365 FROM requests WHERE id=2;
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(2,'issue',2,('2025-01-04 09:00Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('renew',1,1,1,1,'',('2025-01-18 15:00Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=3;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=3;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (3,'approved',5,(('2025-01-18 15:00Z')::timestamptz)-interval '1 hour'), (3,'done',6,('2025-01-18 15:00Z')::timestamptz);
INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until) SELECT 'CD-0000000003',ca_id,key_id,id,(('2025-01-18 15:00Z')::timestamptz)::date,(('2025-01-18 15:00Z')::timestamptz)::date+365 FROM requests WHERE id=3;
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(3,'issue',3,('2025-01-18 15:00Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('revoke',1,1,1,1,'Замена носителя',('2025-01-20 09:00Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=4;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=4;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (4,'approved',5,(('2025-01-20 09:00Z')::timestamptz)-interval '1 hour'), (4,'done',6,('2025-01-20 09:00Z')::timestamptz);
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(1,'revoke',4,('2025-01-20 09:00Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('issue',8,1,3,NULL,'',('2025-01-31 23:59Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=5;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=5;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (5,'approved',5,(('2025-01-31 23:59Z')::timestamptz)-interval '1 hour'), (5,'done',6,('2025-01-31 23:59Z')::timestamptz);
INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until) SELECT 'CD-0000000005',ca_id,key_id,id,(('2025-01-31 23:59Z')::timestamptz)::date,(('2025-01-31 23:59Z')::timestamptz)::date+365 FROM requests WHERE id=5;
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(4,'issue',5,('2025-01-31 23:59Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('revoke',8,1,3,4,'Замена носителя',('2025-02-01 00:00Z')::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=6;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=6;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (6,'approved',5,(('2025-02-01 00:00Z')::timestamptz)-interval '1 hour'), (6,'done',6,('2025-02-01 00:00Z')::timestamptz);
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(4,'revoke',6,('2025-02-01 00:00Z')::timestamptz);
INSERT INTO requests(kind,created_by,ca_id,key_id,target_id,reason,created_at) VALUES ('issue',1,1,1,NULL,'',(least(current_date-350,date '2024-12-01'))::timestamptz-interval '2 hours');
INSERT INTO request_events(request_id,state,actor_id,at) SELECT id,'new',created_by,created_at FROM requests WHERE id=7;
UPDATE requests SET state='done',approved_by=5,executed_by=6 WHERE id=7;
INSERT INTO request_events(request_id,state,actor_id,at) VALUES (7,'approved',5,((least(current_date-350,date '2024-12-01'))::timestamptz)-interval '1 hour'), (7,'done',6,(least(current_date-350,date '2024-12-01'))::timestamptz);
INSERT INTO certificates(serial,ca_id,key_id,request_id,valid_from,valid_until) SELECT 'CD-0000000007',ca_id,key_id,id,((least(current_date-350,date '2024-12-01'))::timestamptz)::date,((least(current_date-350,date '2024-12-01'))::timestamptz)::date+365 FROM requests WHERE id=7;
INSERT INTO certificate_events(certificate_id,kind,request_id,at) VALUES(5,'issue',7,(least(current_date-350,date '2024-12-01'))::timestamptz);
UPDATE certificates SET valid_until=current_date+15 WHERE request_id=7;
INSERT INTO requests(kind,created_by,ca_id,key_id) VALUES ('issue',1,1,1);
INSERT INTO request_events(request_id,state,actor_id) VALUES (8,'new',1);
INSERT INTO incidents(component,detail) VALUES ('Проверка сроков','Первый опрос задержан. Следующий опрос завершён успешно.');
UPDATE certificates c SET revoked_at=e.at,revoked_reason=r.reason FROM certificate_events e JOIN requests r ON r.id=e.request_id WHERE c.id=e.certificate_id AND e.kind='revoke';
SELECT notify_due();
UPDATE keys SET public_der=decode('308201a2300d06092a864886f70d01010105000382018f003082018a0282018100b91ab587de512339ce7e6f4576ccaa986ca9dde648cc9d3d0fd82affd27a8c650f288b4b5125b0b35a19ab6b995c174ea9c7042a23d4ef72fd6418c6e99713537335381123b3054a75ab37e104fd3cfadd8294a769727cc1fee4d1ec04b523c55681549c94b2c070392e13e37fb10a00c7314d2f6e25614a69a62791df38d0f645b16eb3fdd6b0607adfbcd3f63d22767957d50ccf1fc1c9e3fb3cb49cea4605727b40579011ceac9fe32e390248ebd495b48cf80468c2d02be98688d175f06098b27cb52eac34830de53229b525c1dd3a8ff80bcb19a6c46430a3acb78a076d800daee8ca7c9e5dfdc99603b4a525980226359b9799f4376e81e1bed172eb5816e135686c504e1cf5078215e13033cdd15ce7199fb2da5852f90e72807f71f990c91633074d950ec3f72a269ca5a7ea8e3672ae0849f0ce1aae49ee70fdcdb3489c753a0b1f9a2ed2f35e93fcda1767e37bdfdedf11ce9807692baba915b329706cf956a737b718d6d29c25684f0eac722878c6b3444bf14e672c9c09973f0d0203010001','hex'),source_name=label WHERE id=1;
UPDATE keys SET public_der=decode('3059301306072a8648ce3d020106082a8648ce3d03010703420004507b408046a24874982e5d56c7c2b0f5f7c375e072a20dcdba2c9eb2990490e46792f118cf8d68aba438a50d14765033aa21ac5ae96e88aa4d0877a441c7e4a7','hex'),source_name=label WHERE id=3;
COMMIT;
