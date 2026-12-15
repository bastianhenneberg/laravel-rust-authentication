// The application's user model the documentation's examples share.
#[laravel::model::model]
#[derive(laravel::auth::Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    #[serde(skip)]
    pub password: laravel::hash::PasswordHash,
    pub is_active: bool,
    #[default]
    pub is_service_account: bool,
    #[default]
    pub is_super_admin: bool,
    #[default]
    pub locale: String,
    #[serde(skip)]
    pub remember_token: Option<laravel::auth::RememberToken>,
}
