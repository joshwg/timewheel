// Adding tasks to a recipe book, asking first when the book already holds
// one's title for another task: the copy then goes in numbered
// ("Mow lawn 2"), as on the website.
import { Alert } from 'react-native';

import { type Api, type Book, renamedIn } from './api';

// addToBookAsking adds the tasks, and returns the book, or null when the
// user chose not to add them under new names.
export async function addToBookAsking(api: Api, bookId: number, taskIds: number[]): Promise<Book | null> {
  try {
    return await api.addManyToBook(bookId, taskIds);
  } catch (err) {
    const renamed = renamedIn(err);
    if (!renamed) throw err;
    const ok = await new Promise<boolean>((resolve) =>
      Alert.alert(
        'Already in the list',
        (err as Error).message,
        [
          { text: 'Cancel', style: 'cancel', onPress: () => resolve(false) },
          { text: renamed.length === 1 ? `Add as “${renamed[0].as_new}”` : 'Add with new names', onPress: () => resolve(true) },
        ],
        { cancelable: true, onDismiss: () => resolve(false) }
      )
    );
    return ok ? api.addManyToBook(bookId, taskIds, true) : null;
  }
}
