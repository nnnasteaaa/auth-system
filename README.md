# Authentication System

Система аутентификации и авторизации на основе JWT токенов.

## Архитектура проекта

Проект реализован по многослойной архитектуре:

- **Domain** - Доменные сущности и интерфейсы
- **DataAccess** - Слой доступа к данным (DbContext, репозитории)
- **BusinessLogic** - Бизнес-логика (сервисы, модели, утилиты)
- **BackendApi** - REST API контроллеры
- **ClientApp** - Клиентское веб-приложение

## Реализованные задания

### Задание 1 ✅

- Модель пользователя расширена для работы с токенами
- Реализована регистрация и аутентификация через API
- Добавлена защита эндпоинтов с помощью авторизации

### Задание 2 ✅

- Настроена отправка email уведомлений
- Реализовано подтверждение аккаунта через email

### Задание 3 ✅

- Разработан клиент с формами авторизации и регистрации
- Реализован автоматический механизм обновления токенов

## Установка

### Требования

- .NET SDK
- Entity Framework Tools: `dotnet tool install --global dotnet-ef`

### Запуск проекта

1. Восстановление зависимостей:
```bash
dotnet restore
```

2. Создание базы данных:
```bash
cd BackendApi
dotnet ef migrations add InitialCreate --project ../DataAccess
dotnet ef database update --project ../DataAccess
```

3. Запуск API:
```bash
cd BackendApi
dotnet run
```

4. Открыть клиентское приложение: `ClientApp/index.html`

## API

- `POST /api/account/register` - Регистрация нового пользователя
- `POST /api/account/authenticate` - Вход в систему
- `POST /api/account/refresh-token` - Обновление токена
- `POST /api/account/revoke-token` - Отзыв токена
- `GET /api/account/verify-email?token={token}` - Подтверждение email
- `GET /api/account` - Информация о текущем пользователе (требует авторизации)
- `GET /api/users` - Список пользователей (требует роль Admin)

## Технологии

- .NET
- Entity Framework Core
- JWT токены
- BCrypt для хэширования паролей
- SQLite
- HTML, CSS, JavaScript
