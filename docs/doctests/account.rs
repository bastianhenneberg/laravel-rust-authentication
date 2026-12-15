// The user of `user.rs`, as the package needs it.
include!("user.rs");

impl laravel_rust_authentication::AuthenticationUser for User {
    fn email(&self) -> &str {
        &self.email
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn may_sign_in(&self) -> bool {
        self.is_active
    }

    fn mail_locale(&self) -> laravel_rust_authentication::Locale {
        laravel_rust_authentication::Locale::English
    }

    async fn manages_accounts(&self) -> laravel::Result<bool> {
        Ok(self.is_super_admin)
    }

    async fn may_change_sign_in_settings(&self) -> laravel::Result<bool> {
        Ok(self.is_super_admin)
    }

    async fn find_by_email(email: &laravel_rust_authentication::EmailAddress) -> laravel::Result<Option<Self>> {
        User::query().filter(User::email.eq(email.as_str())).first().await
    }

    async fn find_by_id(id: i64) -> laravel::Result<Option<Self>> {
        User::find(id).await
    }

    async fn emails_of(ids: &[i64]) -> laravel::Result<std::collections::HashMap<i64, String>> {
        let users = User::query().filter(User::id.is_in(ids.to_vec())).get().await?;

        Ok(users.into_iter().map(|user| (user.id, user.email)).collect())
    }

    fn hidden_accounts(&self) -> Option<laravel::db::Builder> {
        None
    }

    async fn register(sign_up: laravel_rust_authentication::SignUp) -> laravel::Result<Self> {
        laravel::model::create!(User {
            name: sign_up.name,
            email: sign_up.email.as_str(),
            password: sign_up.password,
            is_active: true
        })
        .await
    }
}
