from static import key_128, plaintext as pt


class AES:
	"""Класс для шифрования и дешифрования по алгоритму AES"""

	def __init__(self, key: int = None):
		"""
		Инициализация AES с ключом

		:param key: Ключ шифрования
		"""
		self.key = key
		self.sbox = self._build_sbox()

	def _build_sbox(self):
		"""
		Создает таблицу подстановок S-box для SubBytes.
		Вычисляется один раз при инициализации.
		:return: Список из 256 элементов
		"""
		sbox = []
		for i in range(256):
			# Для каждого байта применяем операцию SubBytes
			z = self._binary_to_field(i)

			if z != 0:
				z = self._inv_field(z)

			a = self._field_to_binary(z)

			# Аффинное преобразование
			c = 0x63
			new_byte = 0
			for bit_pos in range(8):
				bit = 0
				bit ^= (a >> bit_pos) & 1
				bit ^= (a >> ((bit_pos + 4) % 8)) & 1
				bit ^= (a >> ((bit_pos + 5) % 8)) & 1
				bit ^= (a >> ((bit_pos + 6) % 8)) & 1
				bit ^= (a >> ((bit_pos + 7) % 8)) & 1
				bit ^= (c >> bit_pos) & 1

				new_byte |= (bit << bit_pos)

			sbox.append(new_byte)

		return sbox

	@staticmethod
	def add_round_key(state, round_key):
		"""
		Операция AddRoundKey для AES.
		Выполняет XOR (сложение по модулю 2) между состоянием и раундовым ключом.
		:param state: Текущее состояние (массив из 16 байт)
		:param round_key: Ключ раунда (массив из 16 байт)
		:return: Новое состояние после XOR
		"""
		return [state[i] ^ round_key[i] for i in range(16)]

	def sub_bytes(self, state):
		"""SubBytes через S-box."""
		return [self.sbox[byte] for byte in state]

	@staticmethod
	def shift_rows(state):
		"""
		Операция ShiftRows для AES.
		Циклически сдвигает строки матрицы состояния влево.
		:param state: Массив из 16 байт (представляет матрицу 4x4)
		:return: Преобразованный массив
		"""
		# Создаем матрицу 4x4 из плоского массива
		# state[0:4] - первый столбец, state[4:8] - второй и т.д.
		matrix = [[0] * 4 for _ in range(4)]

		# Заполняем матрицу по столбцам
		for col in range(4):
			for row in range(4):
				matrix[row][col] = state[col * 4 + row]

		# Выполняем сдвиги строк:
		# Строка 0: не сдвигается (s0,0, s0,1, s0,2, s0,3)
		# Строка 1: сдвиг влево на 1 (s1,1, s1,2, s1,3, s1,0)
		# Строка 2: сдвиг влево на 2 (s2,2, s2,3, s2,0, s2,1)
		# Строка 3: сдвиг влево на 3 (s3,3, s3,0, s3,1, s3,2)

		result_matrix = [[0] * 4 for _ in range(4)]

		# Строка 0: без изменений
		result_matrix[0] = matrix[0][:]

		# Строка 1: циклический сдвиг влево на 1
		result_matrix[1] = matrix[1][1:] + matrix[1][:1]

		# Строка 2: циклический сдвиг влево на 2
		result_matrix[2] = matrix[2][2:] + matrix[2][:2]

		# Строка 3: циклический сдвиг влево на 3
		result_matrix[3] = matrix[3][3:] + matrix[3][:3]

		# Преобразуем обратно в плоский массив (по столбцам)
		result = []
		for col in range(4):
			for row in range(4):
				result.append(result_matrix[row][col])

		return result

	@staticmethod
	def _rot_word(word):
		"""
		Циклический сдвиг байтов в слове влево на 1 позицию.
		[a0, a1, a2, a3] -> [a1, a2, a3, a0]
		:param word: Список из 4 байт
		:return: Сдвинутое слово
		"""
		return [word[1], word[2], word[3], word[0]]

	def _sub_word(self, word):
		"""
		Применяет SubBytes (S-box) к каждому байту слова.
		:param word: Список из 4 байт
		:return: Преобразованное слово
		"""
		return self.sub_bytes(word)

	def key_expansion(self, key):
		"""
		Операция расширения ключа KeyExpansion для AES-128.
		:param key: Исходный ключ (16 байт для AES-128)
		:return: Расширенный ключ (44 слова = 176 байт)
		"""
		# Константы раунда RCon
		rcon = [
			0x01000000, 0x02000000, 0x04000000, 0x08000000,
			0x10000000, 0x20000000, 0x40000000, 0x80000000,
			0x1B000000, 0x36000000
		]

		# Преобразуем RCon в список слов (по 4 байта)
		rcon_words = []
		for rc in rcon:
			rcon_words.append([
				(rc >> 24) & 0xFF,
				(rc >> 16) & 0xFF,
				(rc >> 8) & 0xFF,
				rc & 0xFF
			])

		# Инициализация массива слов
		w = []

		# Шаг 1: Первые 4 слова - это исходный ключ
		# w[0] = key[0:4], w[1] = key[4:8], w[2] = key[8:12], w[3] = key[12:16]
		for i in range(4):
			w.append([
				key[4 * i],
				key[4 * i + 1],
				key[4 * i + 2],
				key[4 * i + 3]
			])

		# Шаг 2: Генерация остальных слов (с 4 по 43)
		for i in range(4, 44):
			temp = w[i - 1].copy()  # Копируем предыдущее слово

			# Если индекс кратен 4, применяем специальное преобразование
			if i % 4 == 0:
				# temp = SubWord(RotWord(temp)) ⊕ RCon[i/4]
				temp = self._rot_word(temp)
				temp = self._sub_word(temp)

				# XOR с константой раунда
				rcon_index = (i // 4) - 1
				for j in range(4):
					temp[j] ^= rcon_words[rcon_index][j]

			# w[i] = w[i-4] ⊕ temp
			new_word = []
			for j in range(4):
				new_word.append(w[i - 4][j] ^ temp[j])

			w.append(new_word)

		# Возвращаем массив слов
		return w

	@staticmethod
	def get_round_key(expanded_key, round_num):
		"""
		Извлекает ключ для конкретного раунда из расширенного ключа.
		:param expanded_key: Результат key_expansion (44 слова)
		:param round_num: Номер раунда (0-10 для AES-128)
		:return: Ключ раунда (16 байт)
		"""
		# Каждый раунд использует 4 слова (16 байт)
		start_word = round_num * 4
		round_key = []

		for i in range(4):
			round_key.extend(expanded_key[start_word + i])

		return round_key

	def _field_mult(self, x: int, a: int) -> int:
		"""
		Умножение элемента поля на константу x в GF(2^8).
		:param x: Константа (обычно 2 или 3)
		:param a: Элемент поля (байт)
		:return: Результат умножения в поле
		"""
		if x == 1:
			return a

		# Умножение на 2 в GF(2^8)
		if x == 2:
			result = (a << 1)  # Сдвиг влево
			if a & 0x80:  # Если старший бит был 1
				result ^= 0x1B  # XOR с редукционным многочленом (без x^8)
			return result & 0xFF

		# Умножение на 3 = умножение на (2 + 1)
		if x == 3:
			return self._field_mult(2, a) ^ a

		# Для других значений x используем общий алгоритм
		result = 0
		for _ in range(8):
			if x & 1:
				result ^= a

			high_bit = a & 0x80
			a = (a << 1) & 0xFF

			if high_bit:
				a ^= 0x1B

			x >>= 1

		return result

	def mix_columns(self, state):
		"""
		Операция MixColumns для AES.
		:param state: Массив из 16 байт (состояние 4x4)
		:return: Преобразованное состояние
		"""
		result = [0] * 16

		# Обрабатываем каждый из 4 столбцов
		for c in range(4):
			# Извлекаем байты столбца (индексы: c, c+4, c+8, c+12)
			column = [
				state[c],  # s[0,c]
				state[c + 4],  # s[1,c]
				state[c + 8],  # s[2,c]
				state[c + 12]  # s[3,c]
			]

			# Шаг 1: Преобразуем байты в элементы поля
			t = [self._binary_to_field(byte) for byte in column]

			# Шаг 2: Вычисляем новые значения u0, u1, u2, u3
			# u0 = FieldMult(x, t0) ⊕ FieldMult(x+1, t1) ⊕ t2 ⊕ t3
			u0 = self._field_mult(2, t[0]) ^ self._field_mult(3, t[1]) ^ t[2] ^ t[3]

			# u1 = FieldMult(x, t1) ⊕ FieldMult(x+1, t2) ⊕ t3 ⊕ t0
			u1 = self._field_mult(2, t[1]) ^ self._field_mult(3, t[2]) ^ t[3] ^ t[0]

			# u2 = FieldMult(x, t2) ⊕ FieldMult(x+1, t3) ⊕ t0 ⊕ t1
			u2 = self._field_mult(2, t[2]) ^ self._field_mult(3, t[3]) ^ t[0] ^ t[1]

			# u3 = FieldMult(x, t3) ⊕ FieldMult(x+1, t0) ⊕ t1 ⊕ t2
			u3 = self._field_mult(2, t[3]) ^ self._field_mult(3, t[0]) ^ t[1] ^ t[2]

			# Шаг 3: Преобразуем обратно в байты
			result[c] = self._field_to_binary(u0)
			result[c + 4] = self._field_to_binary(u1)
			result[c + 8] = self._field_to_binary(u2)
			result[c + 12] = self._field_to_binary(u3)

		return result

	def _inv_field(self, a: int) -> int:
		"""
		Операция взятия обратного элемента в заданном поле GF(2^8).
		Использует расширенный алгоритм Евклида для многочленов.
		:param a: Элемент поля (байт 0-255)
		:return: Обратный элемент в поле (0 для входа 0)
		"""
		if a == 0:
			return 0

		# Неприводимый многочлен AES: x^8 + x^4 + x^3 + x + 1 = 0x11B
		mod = 0x11B
		v = mod
		g1 = 1
		g2 = 0
		j = self._gf_degree(a) - 8

		while a != 1:
			if j < 0:
				a, v = v, a
				g1, g2 = g2, g1
				j = -j

			a ^= v << j
			g1 ^= g2 << j

			a %= 256  # Эмуляция 8-битного переполнения
			g1 %= 256

			j = self._gf_degree(a) - self._gf_degree(v)

		return g1

	@staticmethod
	def _gf_degree(a: int) -> int:
		"""
		Вспомогательная функция: вычисляет степень многочлена.
		:param a: Элемент поля
		:return: Степень многочлена
		"""
		res = 0
		a >>= 1
		while a != 0:
			a >>= 1
			res += 1
		return res

	@staticmethod
	def _binary_to_field(byte: int) -> int:
		"""
		Операция преобразования байта в элемент конечного поля.
		В AES байт уже представляет элемент GF(2^8) как многочлен.
		:param byte: Байт (0-255)
		:return: Элемент поля (тот же байт)
		"""
		# Байт интерпретируется как многочлен:
		# например, 0x57 = 01010111 = x^6 + x^4 + x^2 + x + 1
		return byte & 0xFF

	@staticmethod
	def _field_to_binary(field_element: int) -> int:
		"""
		Операция преобразования элемента конечного поля в байт.
		Обратное преобразование (в AES это тождественная операция).
		:param field_element: Элемент поля (0-255)
		:return: Байт
		"""
		return field_element & 0xFF

	def _build_inv_sbox(self):
		"""
		Создает обратную таблицу подстановок (Inverse S-box) для дешифрования.
		:return: Список из 256 элементов
		"""
		inv_sbox = [0] * 256
		for i in range(256):
			inv_sbox[self.sbox[i]] = i
		return inv_sbox

	def inv_sub_bytes(self, state):
		"""
		Обратная операция SubBytes для дешифрования.
		:param state: Массив из 16 байт
		:return: Преобразованный массив
		"""
		if not hasattr(self, 'inv_sbox'):
			self.inv_sbox = self._build_inv_sbox()
		return [self.inv_sbox[byte] for byte in state]

	@staticmethod
	def inv_shift_rows(state):
		"""
		Обратная операция ShiftRows для дешифрования.
		Циклически сдвигает строки матрицы состояния вправо.
		:param state: Массив из 16 байт
		:return: Преобразованный массив
		"""
		matrix = [[0] * 4 for _ in range(4)]

		# Заполняем матрицу по столбцам
		for col in range(4):
			for row in range(4):
				matrix[row][col] = state[col * 4 + row]

		result_matrix = [[0] * 4 for _ in range(4)]

		# Строка 0: без изменений
		result_matrix[0] = matrix[0][:]

		# Строка 1: циклический сдвиг вправо на 1 (влево на 3)
		result_matrix[1] = matrix[1][3:] + matrix[1][:3]

		# Строка 2: циклический сдвиг вправо на 2
		result_matrix[2] = matrix[2][2:] + matrix[2][:2]

		# Строка 3: циклический сдвиг вправо на 3 (влево на 1)
		result_matrix[3] = matrix[3][1:] + matrix[3][:1]

		# Преобразуем обратно в плоский массив
		result = []
		for col in range(4):
			for row in range(4):
				result.append(result_matrix[row][col])

		return result

	def inv_mix_columns(self, state):
		"""
		Обратная операция MixColumns для дешифрования.
		:param state: Массив из 16 байт
		:return: Преобразованное состояние
		"""
		result = [0] * 16

		# Обрабатываем каждый из 4 столбцов
		for c in range(4):
			column = [
				state[c],
				state[c + 4],
				state[c + 8],
				state[c + 12]
			]

			t = [self._binary_to_field(byte) for byte in column]

			# Используем обратные коэффициенты матрицы: 14, 11, 13, 9
			u0 = self._field_mult(14, t[0]) ^ self._field_mult(11, t[1]) ^ self._field_mult(13,
																							t[2]) ^ self._field_mult(9,
																													 t[
																														 3])
			u1 = self._field_mult(9, t[0]) ^ self._field_mult(14, t[1]) ^ self._field_mult(11, t[2]) ^ self._field_mult(
				13, t[3])
			u2 = self._field_mult(13, t[0]) ^ self._field_mult(9, t[1]) ^ self._field_mult(14, t[2]) ^ self._field_mult(
				11, t[3])
			u3 = self._field_mult(11, t[0]) ^ self._field_mult(13, t[1]) ^ self._field_mult(9, t[2]) ^ self._field_mult(
				14, t[3])

			result[c] = self._field_to_binary(u0)
			result[c + 4] = self._field_to_binary(u1)
			result[c + 8] = self._field_to_binary(u2)
			result[c + 12] = self._field_to_binary(u3)

		return result

	def encrypt_block(self, plaintext):
		"""
		Шифрование одного блока (16 байт) AES-128.
		:param plaintext: Открытый текст (16 байт)
		:return: Зашифрованный блок (16 байт)
		"""
		if len(plaintext) != 16:
			raise ValueError("Блок должен содержать 16 байт")

		# Расширение ключа
		key_bytes = self.key.to_bytes(16, byteorder='big')
		expanded_key = self.key_expansion(list(key_bytes))

		# Начальное добавление ключа (Round 0)
		state = self.add_round_key(plaintext, self.get_round_key(expanded_key, 0))

		# 9 основных раундов
		for round_num in range(1, 10):
			state = self.sub_bytes(state)
			state = self.shift_rows(state)
			state = self.mix_columns(state)
			state = self.add_round_key(state, self.get_round_key(expanded_key, round_num))

		# Финальный раунд (без MixColumns)
		state = self.sub_bytes(state)
		state = self.shift_rows(state)
		state = self.add_round_key(state, self.get_round_key(expanded_key, 10))

		return state

	def decrypt_block(self, ciphertext):
		"""
		Дешифрование одного блока (16 байт) AES-128.
		:param ciphertext: Зашифрованный текст (16 байт)
		:return: Расшифрованный блок (16 байт)
		"""
		if len(ciphertext) != 16:
			raise ValueError("Блок должен содержать 16 байт")

		# Расширение ключа
		key_bytes = self.key.to_bytes(16, byteorder='big')
		expanded_key = self.key_expansion(list(key_bytes))

		# Начальное добавление ключа (Round 10)
		state = self.add_round_key(ciphertext, self.get_round_key(expanded_key, 10))

		# 9 обратных раундов
		for round_num in range(9, 0, -1):
			state = self.inv_shift_rows(state)
			state = self.inv_sub_bytes(state)
			state = self.add_round_key(state, self.get_round_key(expanded_key, round_num))
			state = self.inv_mix_columns(state)

		# Финальный обратный раунд (без InvMixColumns)
		state = self.inv_shift_rows(state)
		state = self.inv_sub_bytes(state)
		state = self.add_round_key(state, self.get_round_key(expanded_key, 0))

		return state

	@staticmethod
	def _pad(data):
		"""
		Добавляет padding по стандарту PKCS7.
		:param data: Данные для padding
		:return: Данные с padding
		"""
		padding_length = 16 - (len(data) % 16)
		padding = bytes([padding_length] * padding_length)
		return data + padding

	@staticmethod
	def _unpad(data):
		"""
		Удаляет padding по стандарту PKCS7.
		:param data: Данные с padding
		:return: Данные без padding
		"""
		padding_length = data[-1]
		return data[:-padding_length]

	def encrypt(self, plaintext: str) -> str:
		"""
		Шифрует текст в режиме ECB.
		:param plaintext: Открытый текст (строка)
		:return: Зашифрованный текст в hex
		"""
		# Преобразуем строку в байты и добавляем padding
		plaintext_bytes = plaintext.encode('utf-8')
		padded = self._pad(plaintext_bytes)

		# Шифруем блоками по 16 байт
		ciphertext = []
		for i in range(0, len(padded), 16):
			block = list(padded[i:i + 16])
			encrypted_block = self.encrypt_block(block)
			ciphertext.extend(encrypted_block)

		# Возвращаем в виде hex-строки
		return ''.join([f'{byte:02x}' for byte in ciphertext])

	def decrypt(self, ciphertext: str) -> str:
		"""
		Дешифрует текст из режима ECB.
		:param ciphertext: Зашифрованный текст в hex
		:return: Расшифрованный текст (строка)
		"""
		# Преобразуем hex-строку в байты
		ciphertext_bytes = bytes.fromhex(ciphertext)

		# Дешифруем блоками по 16 байт
		plaintext = []
		for i in range(0, len(ciphertext_bytes), 16):
			block = list(ciphertext_bytes[i:i + 16])
			decrypted_block = self.decrypt_block(block)
			plaintext.extend(decrypted_block)

		# Удаляем padding и преобразуем в строку
		plaintext_bytes = bytes(plaintext)
		unpadded = self._unpad(plaintext_bytes)
		return unpadded.decode('utf-8')


def main() -> None:
	"""Точка запуска файла."""
	aes = AES(key_128)

	# Шифрование
	encrypted = aes.encrypt(pt)
	print(f"Зашифровано: {encrypted}")

	# Дешифрование
	decrypted = aes.decrypt(encrypted)
	print(f"Расшифровано: {decrypted}")

	return None


if __name__ == '__main__':
	main()
