import numpy as np
from PIL import Image

import matplotlib.pyplot as plt

def rgb2gray(rgb):
    return np.dot(rgb[...,:3], [0.2989, 0.5870, 0.1140])

def sobel_filter(image):
    Kx = np.array([[-1, 0, 1], 
                   [-2, 0, 2], 
                   [-1, 0, 1]])
    Ky = np.array([[1, 2, 1], 
                   [0, 0, 0], 
                   [-1, -2, -1]])
    
    Ix = np.zeros(image.shape)
    Iy = np.zeros(image.shape)
    
    for i in range(1, image.shape[0] - 1):
        for j in range(1, image.shape[1] - 1):
            Ix[i, j] = np.sum(Kx * image[i-1:i+2, j-1:j+2])
            Iy[i, j] = np.sum(Ky * image[i-1:i+2, j-1:j+2])
    
    G = np.sqrt(Ix**2 + Iy**2)
    G = (G / G.max()) * 255
    return G

def main():
    image_path = 'logo.png'
    image = Image.open(image_path)
    image = np.array(image)
    gray_image = rgb2gray(image)
    
    edge_image = sobel_filter(gray_image)
    
    plt.imshow(edge_image, cmap='gray')
    plt.title('Edge Detection')
    plt.show()
    

if __name__ == "__main__":
    main()