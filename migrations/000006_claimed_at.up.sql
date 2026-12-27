-- #37: момент, когда владелец почты забрал через Google аккаунт, заведённый на неё
-- по паролю (auth::claim_password_account). Уходит в токены claim'ом claimed_at: по
-- нему wallet-api снимает доступ к леджеру, розданный до захвата.
ALTER TABLE users ADD COLUMN claimed_at TIMESTAMPTZ;

COMMENT ON COLUMN users.claimed_at IS
    'Момент, когда неподтверждённый парольный аккаунт забрал владелец почты через Google; claim claimed_at в токенах. NULL — захвата не было.';
